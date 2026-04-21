/**
 * @author Dalibor Detko xdetkod00
 * @name client.cpp
 */
#include "client.h"

// Global atomic flag for safe signal handling across threads
volatile sig_atomic_t is_going_client = 1;

/**
 * @brief Signal handler for graceful shutdown on SIGINT/SIGTERM
 */
void SignalHandlerClient(int signum) {
  is_going_client = 0;
}

Client::Client(std::vector<unsigned char> &encryption_key, std::string destination_ip, bool is_verbose_mode)
{
  this->encryption_key = encryption_key;
  this->destination_ip = destination_ip;
  this->is_verbose_mode = is_verbose_mode; 
  // IPv4 addresses don't contain colons, IPv6 addresses do
  this->is_ipv4 = destination_ip.find(':') == std::string::npos; 
}

bool Client::GenerateInitialVector(std::array<unsigned char, 16> &iv)
{
  // RAND_bytes() generates cryptographically strong random bytes for IV
  if (RAND_bytes(iv.data(), iv.size()) != 1)
  {
    throw ClientError("Error: Failed to generate random IV.", ReturnCode::RuntimeError);
  }

  return true;
}

int Client::OpenFile(const std::string &filename, std::ifstream &file)
{
  // Open file in binary mode to preserve exact byte content
  file.open(filename, std::ios::binary);

  if (!file.is_open())
  {
    throw ClientError("Error: Could not open file", ReturnCode::RuntimeError);
  }

  return ReturnCode::OK;
}

void Client::ExtractFilename(std::string file_path, std::string &filename)
{
  // find_last_of() searches for last occurrence of any character in set
  size_t last_slash_pos = file_path.find_last_of("/\\");

  if (last_slash_pos == std::string::npos) {
      // std::string::npos indicates no slash found, entire path is filename
      filename = file_path;
  } else {
      // substr() extracts substring starting after the last slash
      filename = file_path.substr(last_slash_pos + 1);
  }
}

int Client::ProcessFile(std::string filePath)
{

  // signal() registers handlers for graceful shutdown on signals
  signal(SIGTERM, SignalHandlerClient); // Termination request
  signal(SIGINT, SignalHandlerClient);  // CTRL+C interrupt

  // Select ICMP header size based on IP version (different structures)
  icmp_header_size = is_ipv4 ? sizeof(icmphdr) : sizeof(icmp6_hdr);

  if (is_verbose_mode)
  {
    std::cout << "File processing started..." << std::endl;
  }

  int sequence_number = 0;
  
  Cipher cipher;

  // IV (Initialization Vector) for AES encryption randomness
  std::array<unsigned char,16> iv;

  std::ifstream file;

  // Reserve 16KB buffer for file chunk processing
  std::vector<unsigned char>fileContentBuffer(FILE_CHUNK);

  int sock_fd;

  // socket() creates raw socket for ICMP packets
  if (is_ipv4)
  {
    // AF_INET = IPv4, SOCK_RAW = raw socket, IPPROTO_ICMP = ICMP protocol
    sock_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

  }
  else{
    // AF_INET6 = IPv6, IPPROTO_ICMPV6 = ICMPv6 protocol
    sock_fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
  }
  
  if (sock_fd < 0)
  {
    throw ClientError("Could not init socket", ReturnCode::SocketError);
  }
  
  // Generate random IV for this encryption session
  Client::GenerateInitialVector(iv);

  OpenFile(filePath, file);

  std::string filename;
  
  ExtractFilename(filePath, filename);

  // Send initial packet with filename and IV to server
  CreateStartPacket(iv,filename, sock_fd, sequence_number);
  
  // Initialize AES encryption context with key and IV
  bool isOkay = cipher.EncryptInit(encryption_key, iv);
  
  if (!isOkay){
    throw ClientError("Encryption init failed", ReturnCode::CryptoError); 
  }

  // Read file in 16KB chunks until EOF or signal interruption
  // read() attempts to read specified bytes, gcount() returns actual bytes read
  while (is_going_client && (file.read(reinterpret_cast<char*>(fileContentBuffer.data()), fileContentBuffer.size()) || file.gcount() > 0))
  {
    // gcount() returns number of characters extracted by last unformatted input operation
    std::size_t bytes_read = file.gcount();

    if (bytes_read == 0) continue;

    // Resize buffer to match actual bytes read (last chunk may be smaller)
    fileContentBuffer.resize(bytes_read);

    // EVP_MAX_BLOCK_LENGTH accounts for padding (up to one full block)
    std::vector<unsigned char>ciphertext(fileContentBuffer.size() + EVP_MAX_BLOCK_LENGTH,0);

    // Encrypt the entire 16KB chunk
    bool isEncryptionUpdateOkay = cipher.EncryptUpdate(fileContentBuffer, ciphertext);

    if (!isEncryptionUpdateOkay)
    {
      throw ClientError("Encryption update failed", ReturnCode::CryptoError); 
    }

    size_t offset = 0;

    // Split encrypted chunk into smaller packets for transmission
    while (offset < ciphertext.size())
    {
      // std::min() selects smaller value to handle last partial packet
      const size_t payload_size = std::min((size_t)PAYLOAD_SIZE, ciphertext.size() - offset);
      
      // Extract payload chunk using iterator range constructor
      std::vector<unsigned char> payload_chunk(
        ciphertext.begin() + offset, 
        ciphertext.begin() + offset + payload_size
      );

      if (is_verbose_mode)
      {
        std::cout << "sent payload chunk of size " << payload_chunk.size() << std::endl;
      }

      CreateDataPacket(payload_chunk.data(), payload_chunk.size(), sequence_number, sock_fd);
      offset += payload_size;
    }
  }

  // Handle graceful shutdown on signal
  if (!is_going_client)
  {
    if (is_verbose_mode)
    {
      std::cout << "\nshutting down program gracefully" << std::endl;
    }

    // Send termination packet and cleanup resources
    CreateEndPacket(0, filename.length(), filename,sequence_number, sock_fd);
    close(sock_fd); // close() releases socket file descriptor
    file.close();
    return ReturnCode::OK;
  }

  // Finalize encryption to flush any remaining buffered data
  bool isOkayFinal = cipher.EncryptFinal(fileContentBuffer);
  
  if(!isOkayFinal){
    throw ClientError("Encryption final failed", ReturnCode::CryptoError); 
  }

  // Send final encrypted data if any remains
  if (fileContentBuffer.size() > 0)
  {
    CreateDataPacket(fileContentBuffer.data(), fileContentBuffer.size(), sequence_number, sock_fd);
  }

  // Send end packet with checksum validation
  CreateEndPacket(0, filename.length(), filename,sequence_number, sock_fd);
  
  close(sock_fd);
  file.close();

  if (is_verbose_mode)
  {
    std::cout << "file has been successfully sent.." << std::endl;
  }

  return ReturnCode::OK;
}



int Client::CreateEndPacket(uint8_t checksum, uint8_t filename_length, std::string filename, int &sequence_number, int sock_fd)
{
  // Calculate total packet size: ICMP header + custom header + filename
  uint16_t total_packet_size = icmp_header_size + sizeof(CipheredEndPacketHeader) + filename_length;

  std::vector<unsigned char>packet(total_packet_size,0);

  // reinterpret_cast converts pointer to custom header structure
  struct CipheredEndPacketHeader *protocol_packet_header =  reinterpret_cast<CipheredEndPacketHeader*>(packet.data() + icmp_header_size);

  // htons() converts host to network byte order (big endian)
  protocol_packet_header->protocol_id = htons(PROTOCOL_ID); 
  protocol_packet_header->code = END_PACKET_TYPE;
  protocol_packet_header->total_packet_size = htons(total_packet_size);
  protocol_packet_header->filename_len = filename_length;

  // memcpy() copies filename bytes into packet after header
  std::memcpy(
    packet.data() + icmp_header_size + sizeof(CipheredEndPacketHeader),
    filename.data(),
    filename_length
  );

  CreateIcmpPacket(packet.data(), total_packet_size, sequence_number);

  SendPacket(packet.data(), total_packet_size, sock_fd, sequence_number);

  return ReturnCode::OK;
}


int Client::CreateStartPacket(std::array<unsigned char,16>iv, std::string filename, int sock_fd, int &sequence_number)
{
  uint8_t filename_len = filename.size();
  uint16_t total_packet_size = icmp_header_size + sizeof(CipheredStartPacketHeader) + filename_len;
  std::vector<unsigned char>packet(total_packet_size,0);

  struct CipheredStartPacketHeader *protocol_packet_header =  reinterpret_cast<CipheredStartPacketHeader*>(packet.data() + icmp_header_size);

  // Fill custom protocol header with transfer initialization data
  protocol_packet_header->total_packet_size = htons(total_packet_size);
  protocol_packet_header->protocol_id = htons(PROTOCOL_ID);
  protocol_packet_header->code = START_PACKET_TYPE;
  protocol_packet_header->iv = iv; // Send IV to server for decryption
  protocol_packet_header->filename_len = filename_len;
  
  // Copy filename string into packet payload
  std::memcpy(
    packet.data() + icmp_header_size + sizeof(CipheredStartPacketHeader), 
    filename.data(),         
    filename_len          
  );

  CreateIcmpPacket(packet.data(), total_packet_size,sequence_number);

  SendPacket(packet.data(),total_packet_size, sock_fd, sequence_number);
  return ReturnCode::OK;
}

int Client::CreateIcmpPacket(unsigned char *packet, int total_packet_size, int &sequence_number)
{
  if (is_ipv4)
  {
    struct icmphdr *icmp_header = (struct icmphdr *)packet;

    // ICMP_ECHO = type 8 (echo request), no htons needed for 8 bit values
    icmp_header->type = ICMP_ECHO;
    icmp_header->code = 0; // Code 0 is standard for echo request
    icmp_header->un.echo.id = htons(PROCESS_ID); // Static ID, could be dynamic for parallel transfers
    icmp_header->un.echo.sequence = htons((uint16_t)sequence_number);
    icmp_header->checksum = 0; // Set to 0 before calculating checksum
    icmp_header->checksum = Utils::CalculateChecksum(packet, total_packet_size); 
  }
  else{
    struct icmp6_hdr *icmp6_header = (struct icmp6_hdr *)packet;
    // ICMP6_ECHO_REQUEST = type 128 for IPv6 echo request
    icmp6_header->icmp6_type = ICMP6_ECHO_REQUEST;
    icmp6_header->icmp6_code = 0;
    icmp6_header->icmp6_id = htons(PROCESS_ID);
    icmp6_header->icmp6_seq = htons((uint16_t)sequence_number);
    icmp6_header->icmp6_cksum = 0; // OS kernel calculates ICMPv6 checksum automatically    
  }

  return ReturnCode::OK;
}

int Client::CreateDataPacket(unsigned char *payload,uint16_t payload_length,  int &sequence_number, int &sock_fd)
{
  int protocol_packet_size = sizeof(CipheredDataPacketHeader) + payload_length;

  uint16_t total_packet_size = icmp_header_size + protocol_packet_size;

  std::vector<unsigned char>packet(total_packet_size,0);

  struct CipheredDataPacketHeader *protocol_packet_header =  reinterpret_cast<CipheredDataPacketHeader*>(packet.data() + icmp_header_size);

  // Fill custom header with packet metadata
  protocol_packet_header->protocol_id = htons((uint16_t)PROTOCOL_ID);
  protocol_packet_header->code = DATA_PACKET_TYPE;
  protocol_packet_header->total_packet_size = htons(total_packet_size);
  // htonl() converts 32 bit value from host to network byte order
  protocol_packet_header->sequence_number = htonl(sequence_number);
  protocol_packet_header->ciphered_data_length = htons(payload_length);
  
  // Calculate checksum of encrypted payload for corruption detection
  uint16_t checksum = Utils::CalculateChecksum(payload, payload_length);
  protocol_packet_header->checksum = htons(checksum);

  // memcpy() copies encrypted data after header
  std::memcpy(
    packet.data() + icmp_header_size + sizeof(CipheredDataPacketHeader),
    payload,          
    payload_length           
  );

  CreateIcmpPacket(packet.data(), total_packet_size,sequence_number);

  SendPacket(packet.data(),total_packet_size, sock_fd, sequence_number);

  return ReturnCode::OK;
}

int Client::SendPacket(unsigned char *packet, int packet_len, int sock_fd, int &sequence_number)
{
  ssize_t status;
  // sockaddr_storage is generic structure for any address family
  struct sockaddr_storage dest_addr_storage; 
  socklen_t addr_len;

  // memset() fills memory with specified byte value (0 = null)
  std::memset(&dest_addr_storage, 0, sizeof(dest_addr_storage));

  if (is_ipv4)
  {
    // reinterpret_cast converts generic storage to IPv4 specific structure
    struct sockaddr_in *dest_addr = reinterpret_cast<struct sockaddr_in *>(&dest_addr_storage);
    addr_len = sizeof(struct sockaddr_in);

    // Configure IPv4 address structure
    dest_addr->sin_family = AF_INET; // Address family IPv4
    dest_addr->sin_port = 0; // Port 0 for ICMP (no port concept)

    // inet_pton() converts IP string to binary network format
    // Returns 1 on success, 0 if invalid format, negative on error
    int ip_status = inet_pton(AF_INET, destination_ip.data(), &dest_addr->sin_addr);
    if (ip_status != 1)
    {
        throw ClientError("Could not convert IP address", ReturnCode::WrongArgument);
    }
  }
  else 
  {
    struct sockaddr_in6 *dest_addr = reinterpret_cast<struct sockaddr_in6 *>(&dest_addr_storage);
    addr_len = sizeof(struct sockaddr_in6);

    // Configure IPv6 address structure
    dest_addr->sin6_family = AF_INET6;
    dest_addr->sin6_port = 0;
    dest_addr->sin6_flowinfo = 0; // Traffic class and flow label
    dest_addr->sin6_scope_id = 0; // Interface scope for link local addresses


    // inet_pton() converts IPv6 string to binary format
    int ip_status =inet_pton(AF_INET6, destination_ip.c_str(), &dest_addr->sin6_addr);
    if (ip_status!= 1)
    {
        throw ClientError("Could not convert IPv6 address", ReturnCode::WrongArgument);
    }
  }

  // sendto() transmits data through socket to specified address
  status = sendto(sock_fd, packet, packet_len, 0, (struct sockaddr *)&dest_addr_storage, addr_len);
  if (status < 0)
  {
      throw ClientError("Packet was not sent", ReturnCode::PacketNotSent);
  }

  // Wait for ACK from server unless signal interruption occurred
  if (is_going_client)
  {

    WaitForReply(sock_fd, sequence_number, dest_addr_storage, addr_len);
  }

  sequence_number++;
  return ReturnCode::OK;
}

/**
 * @brief Waits for ACK or ERROR response from server for sent packet
 * This is simplified acknowledgment system compared to full TCP implementation
 */
int Client::WaitForReply(int sock_fd, uint32_t expected_seq,sockaddr_storage&source_address, socklen_t &addr_len)
{ 
    struct timeval tv;
    tv.tv_sec = 3;  // 3 sekundy
    tv.tv_usec = 0; // 0 mikrosekúnd

    if (setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv) < 0)
    {
        throw ClientError("Error: Failed to set socket timeout", ReturnCode::SocketError);
    }

    struct timeval tv_reset;
    tv_reset.tv_sec = 0;
    tv_reset.tv_usec = 0;

    // Loop until valid reply received or signal interruption
    while(true && is_going_client) 
    {
      std::vector<unsigned char> buffer(MAXIMUM_TRANSITION_UNIT);

      // recvfrom() receives data and stores sender address
      ssize_t bytes_received = recvfrom(sock_fd, buffer.data(), buffer.size(), 0,
                                      (struct sockaddr *)&source_address, &addr_len);

      // Continue waiting if no data received yet                              
      if (bytes_received < 0)
      {
          if (errno == EWOULDBLOCK || errno == EAGAIN)
          {
              setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv_reset, sizeof tv_reset); // Reset
              throw ClientError("Error: Server ACK timeout (3 seconds)", ReturnCode::PacketNotSent);
          }
          
          continue; 
      }

      if (is_ipv4) {
          
        const struct ip *ip_header = reinterpret_cast<const struct ip*>(buffer.data());
        // ip_hl = header length in 32 bit words, multiply by 4 for bytes
        int ip_header_len = ip_header->ip_hl * 4;

        size_t icmp_header_size = sizeof(icmphdr);
        const struct icmphdr *icmp_header = reinterpret_cast<const struct icmphdr*>(buffer.data() + ip_header_len);

        // Verify packet is ICMP Echo Reply for our process
        // ntohs() converts network byte order to host byte order
        if (icmp_header->type == ICMP_ECHOREPLY &&
            ntohs(icmp_header->un.echo.id) == PROCESS_ID)
        {
            size_t payload_offset = ip_header_len + icmp_header_size;

            const CipheredPacketBaseHeader* custom_header = reinterpret_cast<const CipheredPacketBaseHeader*>(buffer.data() + payload_offset);

            // Check if server sent error response
            if (custom_header->code == ERROR_PACKET_TYPE)
            {
              throw ClientError("error from server", ReturnCode::SocketError);
            }

            const CipheredAckPacketHeader* ack_payload = 
                reinterpret_cast<const CipheredAckPacketHeader*>(buffer.data() + payload_offset);
            
            // ntohl() converts 32 bit value from network to host byte order
            uint32_t acked_seq_num = ntohl(ack_payload->sequence_number_acked);

            // Verify ACK is for our expected sequence number
            if (ack_payload->code == ACK_PACKET_TYPE &&
                acked_seq_num == expected_seq)
            {
                return ReturnCode::OK; 
            }
            else {
              continue; // Ignore mismatched ACKs
            }
            
        }
        else {
            continue; // Ignore non reply packets
        }

      } else { // IPv6 handling
          size_t icmp_header_size = sizeof(icmp6_hdr);

          const struct icmp6_hdr *icmp6_header = reinterpret_cast<const struct icmp6_hdr*>(buffer.data());

          // Verify ICMPv6 Echo Reply for our process
          if (icmp6_header->icmp6_type == ICMP6_ECHO_REPLY &&
              ntohs(icmp6_header->icmp6_id) == PROCESS_ID)
          {
              size_t payload_offset = icmp_header_size;
              const CipheredPacketBaseHeader* custom_header = reinterpret_cast<const CipheredPacketBaseHeader*>(buffer.data() + payload_offset);
              
              // Throw exception if server reports error
              if (custom_header->code == ERROR_PACKET_TYPE)
              {
                throw ClientError("error from server", ReturnCode::SocketError);
              }

              const CipheredAckPacketHeader* ack_payload = 
                  reinterpret_cast<const CipheredAckPacketHeader*>(buffer.data() + payload_offset);

              uint32_t acked_seq_num = ntohl(ack_payload->sequence_number_acked);

              // Verify ACK packet with matching sequence number
              if (ack_payload->code == ACK_PACKET_TYPE &&
                  acked_seq_num == expected_seq)
              {
                  return ReturnCode::OK; 
              } else {
                  continue;
              }
          } else {
              continue; // Ignore packets not for us
          }
      }
    } 
    return ReturnCode::OK;
}