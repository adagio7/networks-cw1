#! /usr/bin/python3

import sys, socket, hashlib, time, select
from optparse import OptionParser, OptionValueError

# default parameters
default_ip = '127.0.0.1'
default_port = 50023

# Go-Back-N parameters
DEFAULT_WINDOW_SIZE = 10
DEFAULT_TIMEOUT = 0.5

# Helper functions #

class GoBackN:
  def __init__(self, window_size=DEFAULT_WINDOW_SIZE, timeout=DEFAULT_TIMEOUT):
    self.window_size = window_size
    self.timeout = timeout
    self.base = 0  # oldest unacknowledged packet
    self.next_seq_num = 0  # next sequence number to be used
    self.timer_running = False
    self.timer_start = 0
    self.packets = {}  # seq_num -> packet data
    
  def is_window_full(self):
    return self.next_seq_num >= self.base + self.window_size
    
  def can_send(self):
    return not self.is_window_full()
    
  def send_packet(self, packet_data):
    if self.can_send():
      self.packets[self.next_seq_num] = packet_data
      if self.base == self.next_seq_num:
        self.start_timer()
      self.next_seq_num += 1
      return True
    return False
    
  def receive_ack(self, ack_num):
    if self.base <= ack_num < self.next_seq_num:
      # Remove acknowledged packets
      for seq in range(self.base, ack_num + 1):
        if seq in self.packets:
          del self.packets[seq]
      self.base = ack_num + 1
      if self.base == self.next_seq_num:
        self.stop_timer()
      else:
        self.start_timer()
      return True
    return False
    
  def is_timeout(self):
    if self.timer_running:
      return time.time() - self.timer_start >= self.timeout
    return False
    
  def start_timer(self):
    self.timer_running = True
    self.timer_start = time.time()
    
  def stop_timer(self):
    self.timer_running = False
    
  def get_unacked_packets(self):
    # Return packets from base to next_seq_num-1 for retransmission
    unacked = []
    for seq in range(self.base, self.next_seq_num):
      if seq in self.packets:
        unacked.append((seq, self.packets[seq]))
    return unacked
    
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

  window_size = DEFAULT_WINDOW_SIZE
  # wait for GETs from clients, and transfer file content after each request
  while True:
    (data, sender_address,) = sock.recvfrom(512)
    client_address = data.decode().split("]")[0] + "]"
    req = data.decode().split("]")[1].strip()
    print("Received {}".format(data))
    
    # Handle connection termination
    if req == "ACK FIN":
      sock.sendto("{} ACK".format(client_address).encode(), sender_address)
      continue
      
    # Handle initial cwnd setting from client
    if req.startswith("SET-CWND:"):
      cwnd_value = int(req.split(":")[1].strip())
      window_size = max(1, cwnd_value)  # Use client's requested window size
      print("Set window size to {} as requested by client".format(window_size))
    
    # Handle GET request - start file transfer with Go-Back-N
    if req == "GET":
      print("Starting Go-Back-N file transfer with window size {}".format(window_size))
      gbn = GoBackN(window_size)
      
      # Prepare all packets
      packets_to_send = []
      for index in range(len(content)):
        msg_checksum = get_checksum(content[index])
        msg = "{} {}:{}|{}".format(client_address, index, content[index], msg_checksum)

        packets_to_send.append(msg.encode())
      
      # Send initial window
      packets_sent = 0
      for i in range(min(window_size, len(packets_to_send))):
        if gbn.send_packet(packets_to_send[i]):
          sock.sendto(packets_to_send[i], sender_address)
          packets_sent += 1
          # print("Sent packet {}".format(i))
      
      FAST_RTX_DUPS = 3
      fast_retransmit_count = 0
      prev_ack_num = None
      while not gbn.is_complete() or packets_sent < len(packets_to_send):
        try:
          # Set timeout for receiving ACKs
          sock.settimeout(1)
          
          # Check for timeout
          if gbn.is_timeout():
            print("Timeout occurred, retransmitting from base {}".format(gbn.base))
            # Retransmit all unacknowledged packets
            for seq_num, packet_data in gbn.get_unacked_packets():
              sock.sendto(packet_data, sender_address)
              print("Retransmitted packet {}".format(seq_num))
            gbn.start_timer()
          
          # Try to receive ACK
          try:
            (ack_data, ack_sender) = sock.recvfrom(512)
            if ack_sender == sender_address:
              ack_req = ack_data.decode().split("]")[1].strip()
              print("Received ACK: {}".format(ack_req))
              
              if ack_req.startswith("ACK "):
                try:
                  ack_num = int(ack_req.split()[1])

                  # Duplicate-ACK detection for fast retransmit
                  if prev_ack_num is None or ack_num != prev_ack_num:
                    # New ACK number - reset duplicate counter
                    prev_ack_num = ack_num
                    fast_retransmit_count = 0
                  else:
                    # Same ACK as before -> duplicate
                    fast_retransmit_count += 1

                  # Trigger fast retransmit after 3 duplicate ACKs
                  if fast_retransmit_count >= FAST_RTX_DUPS:
                    missing_seq = ack_num + 1
                    print("Fast retransmit triggered for ACK {} (missing seq {})".format(ack_num, missing_seq))
                    # Retransmit the missing packet if it's in our window
                    if missing_seq in gbn.packets:
                      sock.sendto(gbn.packets[missing_seq], sender_address)
                      print("Fast retransmitted packet {}".format(missing_seq))
                      # Restart timer after fast retransmit
                      gbn.start_timer()
                    else:
                      print("No packet found for fast retransmit with seq {}".format(missing_seq))
                    # Reset duplicate counter after triggering fast retransmit
                    fast_retransmit_count = 0

                  # Process the ACK and advance window if possible
                  if gbn.receive_ack(ack_num):
                    print("ACK {} processed, base now {}".format(ack_num, gbn.base))
                    # Reset duplicate tracking when window advances
                    prev_ack_num = ack_num
                    fast_retransmit_count = 0
                    
                    # Send new packets if window allows and more packets available
                    while gbn.can_send() and packets_sent < len(packets_to_send):
                      if gbn.send_packet(packets_to_send[packets_sent]):
                        sock.sendto(packets_to_send[packets_sent], sender_address)
                        print("Sent new packet {}".format(packets_sent))
                        packets_sent += 1
                      else:
                        break
                except ValueError:
                  print("Invalid ACK number received")
          
          except socket.timeout:
            # Continue to check for timeout
            pass
            
        except KeyboardInterrupt:
          break
      
      # Send FIN message
      fin_msg = "{} FIN".format(client_address)
      sock.sendto(fin_msg.encode(), sender_address)
      print("File transfer completed, sent FIN")
      
      # Reset socket timeout
      sock.settimeout(None)

