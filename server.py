#! /usr/bin/python3

import sys, socket, hashlib, time, select
from optparse import OptionParser, OptionValueError

# default parameters
default_ip = '127.0.0.1'
default_port = 50023

# Server Parameters
DEFAULT_TIMEOUT = 1.0
SLOW_START_THRESHOLD = 16
ALPHA = 0.9 # EWMA weight for RTT
BETA = 0.25 # EWMA weight for RTT variation
RTT_VAR_MULTIPLIER = 4
CLOCK_GRANULARITY = 0.01
RTO_BACKOFF_FACTOR = 2.0
FAST_RTX_DUPS = 3

# Helper functions #

class RTTEstimator:
  def __init__(self, initial_rto=DEFAULT_TIMEOUT):
    self.rto = initial_rto
    self.initialized = False
    self.ewma_rtt = 0.0
    self.rttvar = 0.0
    self.min_rto = 0.2
    self.max_rto = 5.0
    
  def update_rtt(self, sample_rtt):
    """Update RTT estimation with new sample using EWMA"""
    print("RTT sample: {:.3f}s".format(sample_rtt))

    # initialization
    if not self.initialized:
      self.ewma_rtt = sample_rtt
      self.rttvar = sample_rtt / 2
      self.initialized = True
      # print("Initial RTT estimate: {:.3f}s, RTO set to {:.3f}s".format(self.ewma_rtt, self.rto))
    
    else:
      delta = abs(sample_rtt - self.ewma_rtt)
      self.rttvar = (1 - BETA) * self.rttvar + BETA * delta
      self.ewma_rtt = (1 - ALPHA) * self.ewma_rtt + ALPHA * sample_rtt

    rto_candidate = self.ewma_rtt + RTT_VAR_MULTIPLIER * self.rttvar
    self.rto = max(self.min_rto, min(self.max_rto, rto_candidate))
    print("Updated RTT estimate: {:.3f}s, RTO set to {:.3f}s".format(self.ewma_rtt, self.rto))

  def get_rto(self):
    return self.rto
    
  def backoff_rto(self):
    self.rto = min(self.max_rto, self.rto * RTO_BACKOFF_FACTOR)
    print("RTO backed off to {:.3f}s".format(self.rto))

class CongestionControl:
  def __init__(self, initial_cwnd=1, ssthresh=SLOW_START_THRESHOLD):
    self.cwnd = float(initial_cwnd)  # Use float for fractional increments
    self.ssthresh = ssthresh
    self.slow_start_mode = True
    
  def set_cwnd(self, new_cwnd):
    """Explicitly set congestion window (for SET-CWND command)"""
    self.cwnd = float(max(1, new_cwnd))
    if self.cwnd > self.ssthresh:
      self.slow_start_mode = False
    print("CWND explicitly set to {}".format(self.get_cwnd()))
    
  def get_cwnd(self):
    return int(self.cwnd)
    
  def on_new_ack_received(self):
    """Update cwnd when a NEW (advancing) ACK is received"""
    if self.slow_start_mode and self.cwnd < self.ssthresh:
      self.cwnd += 1.0
      
      # Check if we should exit slow start
      if self.cwnd >= self.ssthresh:
        self.slow_start_mode = False
        print("Exiting slow start mode at cwnd={}".format(self.get_cwnd()))
    else:
      # congestion avoidance
      self.slow_start_mode = False
      
      # Increase cwnd by 1/cwnd per ACK ≈ 1 per RTT
      increment = 1.0 / self.cwnd
      self.cwnd += increment
        
  def on_timeout(self):
    """Update cwnd when timeout occurs (TCP Tahoe behavior)"""
    old_cwnd = self.get_cwnd()
    self.ssthresh = max(int(self.cwnd // 2), 2)
    self.cwnd = 1.0
    self.slow_start_mode = True
    print("TIMEOUT: cwnd {} -> {}, ssthresh={} (entering slow start)".format(
      old_cwnd, self.get_cwnd(), self.ssthresh))
    
  def on_fast_retransmit(self):
    """Update cwnd when fast retransmit occurs (TCP Reno behavior)"""
    old_cwnd = self.get_cwnd()
    # MULTIPLICATIVE DECREASE: Cut cwnd in half, but stay in slow start if cwnd was small
    self.ssthresh = max(int(self.cwnd // 2), 2)
    self.cwnd = float(self.ssthresh)
    # Stay in slow start mode if cwnd is still below threshold after reduction
    self.slow_start_mode = (self.cwnd < SLOW_START_THRESHOLD)
    mode = "slow start" if self.slow_start_mode else "congestion avoidance"
    print("FAST RETRANSMIT: cwnd {} -> {}, ssthresh={} (entering {})".format(
      old_cwnd, self.get_cwnd(), self.ssthresh, mode))
      
  def on_congestion_detected(self):
    """Handle explicit congestion notification (more aggressive than fast retransmit)"""
    old_cwnd = self.get_cwnd()
    # More aggressive response to explicit congestion
    # self.ssthresh = max(int(self.cwnd // 4), 1)  # Quarter the threshold
    self.ssthresh = int(self.cwnd // 4)
    self.cwnd = float(self.ssthresh)
    self.slow_start_mode = False
    print("EXPLICIT CONGESTION: cwnd {} -> {}, ssthresh={} (aggressive reduction)".format(
      old_cwnd, self.get_cwnd(), self.ssthresh))

class GoBackN:
  def __init__(self, congestion_control: CongestionControl):
    self.cc = congestion_control  # Reference to congestion control
    self.rtt_estimator = RTTEstimator()  # RTT estimation and adaptive timeout
    self.base = 0  # oldest unacknowledged packet
    self.next_seq_num = 0  # next sequence number to be used
    self.timer_running = False
    self.timer_start = 0
    self.packets = {}  # seq_num -> packet data
    self.send_times = {}  # seq_num -> send timestamp for RTT measurement
    
  def get_window_size(self):
    return self.cc.get_cwnd()
    
  def is_window_full(self):
    return self.next_seq_num >= self.base + self.get_window_size()
    
  def can_send(self):
    return not self.is_window_full()
    
  def send_packet(self, packet_data):
    if self.can_send():
      self.packets[self.next_seq_num] = packet_data
      self.send_times[self.next_seq_num] = time.time()  # Record send time for RTT
      if self.base == self.next_seq_num:
        self.start_timer()
      self.next_seq_num += 1
      return True
    return False
    
  def receive_ack(self, ack_num):
    if self.base <= ack_num < self.next_seq_num:
      current_time = time.time()
      
      # Measure RTT for the acknowledged packets
      if ack_num in self.send_times:
        sample_rtt = current_time - self.send_times[ack_num]
        self.rtt_estimator.update_rtt(sample_rtt)
      
      # Remove acknowledged packets and their send times
      for seq in range(self.base, ack_num + 1):
        if seq in self.packets:
          del self.packets[seq]
        if seq in self.send_times:
          del self.send_times[seq]
          
      self.base = ack_num + 1
      if self.base == self.next_seq_num:
        self.stop_timer()
      else:
        self.start_timer()
      return True
    return False
    
  def is_timeout(self):
    if self.timer_running:
      elapsed = time.time() - self.timer_start
      return elapsed >= self.rtt_estimator.get_rto()
    return False
    
  def start_timer(self):
    self.timer_running = True
    self.timer_start = time.time()
    
  def stop_timer(self):
    self.timer_running = False
    
  def on_timeout_occurred(self):
    """Called when timeout occurs - backoff the RTO"""
    self.rtt_estimator.backoff_rto()
    self.cc.on_timeout()
    
  def get_unacked_packets(self):
    # Return packets from base to next_seq_num-1 for retransmission
    unacked = []
    for seq in range(self.base, self.next_seq_num):
      if seq in self.packets:
        unacked.append((seq, self.packets[seq]))
    return unacked
    
  def retransmit_packet(self, seq_num):
    """Retransmit a specific packet and update its send time"""
    if seq_num in self.packets:
      # Avoid duplicate entries in send_times
      if seq_num in self.send_times:
        del self.send_times[seq_num]

      self.send_times[seq_num] = time.time()  # Update send time for RTT measurement
      return self.packets[seq_num]
    return None
    
  def is_complete(self):
    return self.base == self.next_seq_num

def get_checksum(msg):
  return hashlib.md5(msg.encode()).hexdigest()

def check_port(option, opt_str, value, parser):
  if value < 32768 or value > 61000:
    raise OptionValueError("need 32768 <= port <= 61000")
  parser.values.port = value

def check_address(option, opt_str, value, parser):
  value_array = value.split(".")
  if len(value_array) < 4 or \
     int(value_array[0]) < 0 or int(value_array[0]) > 255 or \
     int(value_array[1]) < 0 or int(value_array[1]) > 255 or \
     int(value_array[2]) < 0 or int(value_array[2]) > 255 or \
     int(value_array[3]) < 0 or int(value_array[3]) > 255:
    raise OptionValueError("IP address must be specified as [0-255].[0-255].[0-255].[0-255]")
  parser.values.ip = value

# Main #

if __name__ == "__main__":
  # parse CLI arguments
  # NOTE: do NOT remove support for the following options
  parser = OptionParser()
  parser.add_option("-p", "--port", dest="port", type="int", action="callback",
                    callback=check_port, metavar="PORTNO", default=default_port,
                    help="UDP port to listen on (default: {})".format(default_port))
  parser.add_option("-a", "--address", dest="ip", type="string", action="callback",
                    callback=check_address, metavar="IPNO", default=default_ip,
                    help="IP port to listen on (default: {})".format(default_ip))
  (options, args) = parser.parse_args()
  own_ip = options.ip
  own_port = options.port

  # create a socket for packet exchanges with the clients
  sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  own_address = (own_ip, own_port)
  sock.bind(own_address)

  # print that we are ready
  # NOTE: do NOT remove the following print
  print("%s: listening on IP %s and UDP port %d" % (sys.argv[0], own_ip, own_port))
  sys.stdout.flush()

  # extract content of file to transfer 
  content = ["FILENAME server_file.txt"]
  with open("server_file.txt") as f:
    content += f.readlines()

  # Store congestion control per client
  client_congestion_controls = {}
  
  # wait for GETs from clients, and transfer file content after each request
  while True:
    (data, sender_address,) = sock.recvfrom(512)
    
    raw_message = data.decode()
    client_address = raw_message.split("]")[0] + "]"
    req = raw_message.split("]")[1].strip()
    print("Received {}".format(data))
    
    # Handle connection termination
    if req == "ACK FIN":
      sock.sendto("{} ACK".format(client_address).encode(), sender_address)
      # Clean up client state
      if client_address in client_congestion_controls:
        del client_congestion_controls[client_address]
      continue
    
    # Handle initial cwnd setting from client (before GET)
    if req.startswith("SET-CWND:"):
      cwnd_value = int(req.split(":")[1].strip())
      cc = CongestionControl()
      cc.set_cwnd(cwnd_value)
      client_congestion_controls[client_address] = cc
      print("Set initial window size to {} for client {}".format(cc.get_cwnd(), client_address))
      continue
    
    # Handle GET request - start file transfer with Go-Back-N
    if req == "GET":
      # Get or create congestion control for this client
      cc = client_congestion_controls.get(client_address, CongestionControl())
      client_congestion_controls[client_address] = cc
      
      print("Starting Go-Back-N file transfer with initial window size {}".format(cc.get_cwnd()))
      gbn = GoBackN(cc)
      
      # Prepare all packets
      packets_to_send = []
      for index in range(len(content)):
        msg_checksum = get_checksum(content[index])
        msg = "{} {}:{}|{}".format(client_address, index, content[index], msg_checksum)
        packets_to_send.append(msg.encode())
      
      print("Total packets to send: {}".format(len(packets_to_send)))
      
      # Send initial window
      packets_sent = 0
      
      # Send initial packets up to window size
      while gbn.can_send() and packets_sent < len(packets_to_send):
        if gbn.send_packet(packets_to_send[packets_sent]):
          sock.sendto(packets_to_send[packets_sent], sender_address)
          print("Sent initial packet {} (cwnd={})".format(packets_sent, cc.get_cwnd()))
          packets_sent += 1
        else:
          break
      
      # Fast retransmit variables
      fast_retransmit_count = 0
      prev_ack_num = None
      
      print("Starting main transmission loop...")
      
      # Continue until: all packets sent AND all packets acknowledged
      while True:
        # Exit condition: all packets sent and acknowledged
        if packets_sent >= len(packets_to_send) and gbn.is_complete():
          print("Transfer complete: sent={}, total={}, base={}".format(
            packets_sent, len(packets_to_send), gbn.base))
          break
        
        # Safety check to prevent infinite loops
        if gbn.base >= len(packets_to_send):
          print("All packets acknowledged (base={}), force exit".format(gbn.base))
          break
        
        try:
          # Set socket timeout for receiving ACKs
          sock.settimeout(0.3)
          
          # Try to receive ACK
          (ack_data, ack_sender) = sock.recvfrom(512)
          if ack_sender == sender_address:
            ack_req = ack_data.decode().split("]")[1].strip()
            
            if ack_req.startswith("ACK "):
              try:
                ack_num = int(ack_req.split()[1])
                
                is_duplicate = (prev_ack_num is not None and ack_num == prev_ack_num)
                
                if is_duplicate:
                  fast_retransmit_count += 1
                  print("Duplicate ACK {} (count: {})".format(ack_num, fast_retransmit_count))
                  
                  # Check for fast retransmit trigger
                  if fast_retransmit_count >= FAST_RTX_DUPS:
                    missing_seq = ack_num + 1
                    print("=== FAST RETRANSMIT EVENT ===")
                    print("Missing packet {} (after {} duplicate ACKs)".format(missing_seq, fast_retransmit_count))
                    cc.on_fast_retransmit()
                    
                    # Fast retransmit with updated send time for RTT measurement
                    packet_data = gbn.retransmit_packet(missing_seq)
                    if packet_data:
                      sock.sendto(packet_data, sender_address)
                      print("Fast retransmitted packet {} (RTO={:.3f}s)".format(
                        missing_seq, gbn.rtt_estimator.get_rto()))
                      gbn.start_timer()
                    
                    fast_retransmit_count = 0
                
                # Process new (non-duplicate) ACK
                else:
                  prev_ack_num = ack_num
                  fast_retransmit_count = 0
                  
                  # Try to advance the window
                  if gbn.receive_ack(ack_num):
                    print("=== NEW ACK EVENT ===")
                    print("ACK {} processed, base advances to {} (cwnd {})".format(ack_num, gbn.base, cc.get_cwnd()))
                    cc.on_new_ack_received()  # Update congestion control
                    
                    # Send new packets to fill the window
                    new_packets_sent = 0
                    while gbn.can_send() and packets_sent < len(packets_to_send):
                      if gbn.send_packet(packets_to_send[packets_sent]):
                        sock.sendto(packets_to_send[packets_sent], sender_address)
                        print("Sent new packet {} (cwnd={})".format(packets_sent, cc.get_cwnd()))
                        packets_sent += 1
                        new_packets_sent += 1
                      else:
                        break
                    
                    if new_packets_sent > 0:
                      print("Sent {} new packets".format(new_packets_sent))
              
              except ValueError:
                print("Invalid ACK number in: {}".format(ack_req))

            elif ack_req.startswith("**Congest-dropped**"):
              print("CONGESTION DROP detected via ACK: {}".format(ack_req))
              cc.on_congestion_detected()
                
        except socket.timeout:
          # No ACK received within timeout - check for RTO timeout
          if gbn.is_timeout():
            print("=== TIMEOUT EVENT ===")
            current_rto = gbn.rtt_estimator.get_rto()
            print("Timeout after {:.3f}s (RTO={:.3f}s), retransmitting from base {}".format(
              time.time() - gbn.timer_start, current_rto, gbn.base))
            print("Congestion control: cwnd {} -> 1".format(cc.get_cwnd()))
            
            gbn.on_timeout_occurred()  # Backoff RTO and update congestion control
            
            # Retransmit all unacknowledged packets with updated send times
            retransmitted_count = 0
            for seq_num, _ in gbn.get_unacked_packets():
              packet_data = gbn.retransmit_packet(seq_num)
              if packet_data:
                sock.sendto(packet_data, sender_address)
                print("Retransmitted packet {} (new RTO={:.3f}s)".format(
                  seq_num, gbn.rtt_estimator.get_rto()))
                retransmitted_count += 1
            
            if retransmitted_count > 0:
              gbn.start_timer()
              print("Retransmitted {} packets".format(retransmitted_count))
          # If not timeout yet, continue loop to try receiving again
            
      
      # Send FIN message
      fin_msg = "{} FIN".format(client_address)
      sock.sendto(fin_msg.encode(), sender_address)
      print("File transfer completed, sent FIN")
      
      # Reset socket timeout
      sock.settimeout(None)

