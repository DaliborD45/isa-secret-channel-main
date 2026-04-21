/**
 * @author Dalibor Detko xdetkod00
 * @name server.cpp
 */
#include "server.h"


volatile sig_atomic_t is_going_server = 1;

void SignalHandlerServer(int signum) {
  is_going_server = 0;
}


Server::Server(std::vector<unsigned char>&encryption_key, bool &is_verbose_mode)
{
  if (is_verbose_mode)
  {
    std::cout << "Server initialized with IP: "  << " and encryption key: " << std::endl;
  }
  this->encryption_key = encryption_key;
  this->is_verbose_mode = is_verbose_mode; 
}

int Server::StartListen()
{
   // signal() registers handlers that execute when process receives signals
   signal(SIGTERM, SignalHandlerServer); // SIGTERM = termination request
   signal(SIGINT, SignalHandlerServer);  // SIGINT = interrupt signal (CTRL+C)

    // socket() creates endpoint for communication, returns file descriptor
    // AF_INET = IPv4, SOCK_RAW = raw socket access, IPPROTO_ICMP = ICMP protocol
    int sock_v4 = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock_v4 < 0) {
        throw ServerError("Could not init socket for v4", ReturnCode::RuntimeError);
    }

    // AF_INET6 = IPv6, IPPROTO_ICMPV6 = ICMPv6 protocol
    int sock_v6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);

    if (sock_v6 < 0) {
      throw ServerError("Could not init socket for v6", ReturnCode::RuntimeError);
    }

    std::ofstream outfile;
    std::vector<unsigned char> buffer(MAXIMUM_TRANSITION_UNIT);

    // sockaddr_storage is generic structure large enough for any address family
    struct sockaddr_storage source_address;
    socklen_t addr_len = sizeof(source_address);

    std::vector<unsigned char> file_chunk_buffer;
    file_chunk_buffer.reserve(FILE_CHUNK);
    int added_data = 0;

    // pollfd structure for poll() to monitor multiple file descriptors
    struct pollfd fds[2];
    fds[0].fd = sock_v4;
    fds[0].events = POLLIN; // POLLIN = data available to read
    fds[1].fd = sock_v6;
    fds[1].events = POLLIN;

    while (is_going_server)
    {
        // poll() waits for events on file descriptors, -1 = wait indefinitely
        int ret = poll(fds, 2, -1); 

        if (ret < 0) {
            break;
        }

        int bytes_received = -1;

        // Check which socket has data ready (revents = returned events)
        if (fds[0].revents & POLLIN) 
        {
            addr_len = sizeof(source_address); 
            // recvfrom() receives data from socket and stores sender address
            bytes_received = recvfrom(sock_v4, buffer.data(), buffer.capacity(), 0,
                                      (struct sockaddr *)&source_address, &addr_len);
            is_ipv4 = true;
        } 
        else if (fds[1].revents & POLLIN) 
        {
            addr_len = sizeof(source_address); 
            bytes_received = recvfrom(sock_v6, buffer.data(), buffer.capacity(), 0,
                                      (struct sockaddr *)&source_address, &addr_len);
            is_ipv4 = false;
        }
        else
        {
            continue; 
        }

        if (bytes_received < 0)
        {
            continue; 
        }
        buffer.resize(bytes_received);

        try
        {
            int packet_type = ProcessPacket(buffer, file_chunk_buffer, added_data);
            buffer.resize(MAXIMUM_TRANSITION_UNIT);
            if (packet_type == START_PACKET_TYPE || packet_type == DATA_PACKET_TYPE || packet_type == END_PACKET_TYPE)
            {
              SendAck(last_sequence_number,sock_v4, sock_v6, source_address, addr_len);   
            }
            if (packet_type == END_PACKET_TYPE)
            {
                // Reset state for next file transfer
                buffer.clear();
                file_chunk_buffer.clear();
                last_sequence_number = 0;
                added_data = 0; 
            }

        }
        catch (const TransferError& e)
        {
            // Reset state on error
            buffer.clear();
            file_chunk_buffer.clear();
            last_sequence_number = 0;
            added_data = 0; 

            SendError(e,sock_v4, sock_v6, source_address, addr_len);
        }
    }
    if (is_verbose_mode)
    {
      std::cout << "gracefully shutting down" << std::endl;
    }
    // close() closes file descriptor and releases resources
    close(sock_v4);
    close(sock_v6);
    return 0;
}

int Server::ProcessPacket(const std::vector<unsigned char> &packet_buffer,std::vector<unsigned char> &file_chunk_buffer, int &added_data)
{
  const unsigned char* payload = nullptr;

  // Parse packet based on IP version
  if (is_ipv4)
  {
    // reinterpret_cast converts pointer type without modifying underlying data
    const struct ip *ip_header = reinterpret_cast<const struct ip*>(packet_buffer.data());
    // ip_hl = header length in 32-bit words, multiply by 4 for bytes
    int ip_header_len = ip_header->ip_hl * 4;

    const icmphdr *icmp_header = reinterpret_cast<const icmphdr*>(packet_buffer.data()+ip_header_len);

    // Only process ICMP Echo Request packets (type 8, code 0)
    if (icmp_header->type != ICMP_ECHO || icmp_header->code != 0){
      return ReturnCode::OK;
    };

    // Payload starts after IP header and ICMP header
    payload = packet_buffer.data() + ip_header_len + sizeof(icmphdr);
  }
  else{
    const icmp6_hdr *icmp_header = reinterpret_cast<const icmp6_hdr*>(packet_buffer.data());
    // ICMP6_ECHO_REQUEST = type 128 for IPv6 echo request
    if (icmp_header->icmp6_type != ICMP6_ECHO_REQUEST || icmp_header->icmp6_code != 0) {
        return ReturnCode::OK;
    }

    payload = packet_buffer.data() + sizeof(icmp6_hdr);
  }


  const CipheredPacketBaseHeader* custom_header = reinterpret_cast<const CipheredPacketBaseHeader*>(payload);
  // ntohs() converts 16-bit value from network byte order to host byte order
  uint16_t protocol_id = ntohs(custom_header->protocol_id);

  // Reject packets with unrecognized protocol ID (allows for future extensions)
  if (protocol_id != PROTOCOL_ID)
  {
    if (is_verbose_mode)
    {
      std::cout << "protocol id is not recognizable";
    }

    return ReturnCode::OK;
  }
  
  // Extract packet type from header (0=Start, 1=Data, 2=End)
  uint8_t custom_header_code = custom_header->code;

  // Process data packets first as they're most frequent
  if (custom_header_code == DATA_PACKET_TYPE){
    ProcessDataPacket(payload, file_chunk_buffer, added_data);
    return custom_header_code;
  }
  else if (custom_header_code == START_PACKET_TYPE)
  {
    if (is_verbose_mode)
    {
      std::cout << "---------------" << std::endl;
      std::cout << "filename decrypting started..." << std::endl;
    }
  
    ProcessStartPacket(payload);
    return custom_header_code;
  }
  else if (custom_header_code == END_PACKET_TYPE)
  {
    DecryptData(file_chunk_buffer, added_data);
    ProcessEndPacket(payload);
    if (is_verbose_mode)
    {
      std::cout << "filename decrypting ended..." << std::endl;
    }

    return custom_header_code;
  }
  else{
    throw ServerError("Unknown packet code", ReturnCode::WrongPacket);
  }

  return ReturnCode::OK;
}

int Server::DecryptData(std::vector<unsigned char> &file_chunk_buffer, int &added_data)
{
  std::vector<unsigned char>plaintext;

  if (is_verbose_mode)
  {
    std::cout<< "file_chunk_buffer.size()" << file_chunk_buffer.size() << std::endl;
  }
  
  // Decrypt accumulated ciphertext chunk using cipher context
  int isOK = cipher->DecryptUpdate(file_chunk_buffer, plaintext);

  if (!isOK){
    throw ServerError("Decrypt not updated", ReturnCode::CryptoError);
  }

  // Write decrypted data to file if available
  if (!plaintext.empty())
  {
    file_writer->append(plaintext.data(),plaintext.size());
    file_chunk_buffer.clear();
    added_data = 0;
  }

  return ReturnCode::OK;
}

int Server::ProcessDataPacket(const unsigned char*payload, std::vector<unsigned char> &file_chunk_buffer, int &added_data){
  // Verify start packet was received before processing data
  if (!isStartPacketSent)
  {
    throw ServerError("Cannot process data packet before start packet", ReturnCode::PacketNotSent);
  }

  const CipheredDataPacketHeader* packet = reinterpret_cast<const CipheredDataPacketHeader*>(payload);

  // ntohs() converts 16-bit network byte order (big-endian) to host byte order
  uint16_t  ciphered_data_length = ntohs(packet->ciphered_data_length);
  uint16_t packet_checksum = ntohs(packet->checksum);

  const unsigned char *packet_payload = payload + sizeof(CipheredDataPacketHeader);
  // ntohl() converts 32-bit value from network to host byte order
  uint32_t seq_number = ntohl(packet->sequence_number);
  
  // Verify packets arrive in sequential order (seq should be last_seq + 1)
  // Note: Ideally should handle out-of-order packets and reorder them
  if (last_sequence_number != seq_number -1)
  {
    std::cout << "last_sequence_number" << last_sequence_number << std::endl; 
    std::cout << "seq_number" << seq_number << std::endl; 
    throw ServerError("the packets did not arrive in correct order",ReturnCode::PacketNotSent);
  }

  last_sequence_number = seq_number;

  // Calculate checksum locally to verify data integrity
  uint16_t server_checksum = Utils::CalculateChecksum(packet_payload,ciphered_data_length);

  if ( packet_checksum != server_checksum)
  {
    throw ServerError("Corrupted packet by checksum", ReturnCode::CorruptedPacket);
  }

  // insert() appends range of elements to vector end
  file_chunk_buffer.insert(
    file_chunk_buffer.end(),
    packet_payload,
    packet_payload + ciphered_data_length
  );

  added_data += ciphered_data_length;
  
  if (is_verbose_mode)
  {
    std::cout << "data were added, now we have " << added_data << std::endl;
  }
  
  // Wait for full chunk before decrypting
  if (added_data < FILE_CHUNK)
  {
    return ReturnCode::OK;
  }

  // Detect data corruption if buffer exceeds expected size
  if (added_data > FILE_CHUNK){
    throw ServerError("packet did not arrive correctly", ReturnCode::CorruptedPacket);
  }

  // Decrypt full chunk
  DecryptData(file_chunk_buffer, added_data);
  return ReturnCode::OK;
}


int Server::ProcessStartPacket(const unsigned char*payload){
  // Initialize file writer and cipher for new transfer
  file_writer = new FileWriter();
  cipher = new Cipher();

  const CipheredStartPacketHeader *packet = reinterpret_cast<const CipheredStartPacketHeader*>(payload);
  
  uint8_t filename_len = packet->filename_len;
  iv = packet->iv; // Initialization Vector for AES decryption
  std::vector<unsigned char>filename(filename_len,0);

  if (filename_len <= 0)
  {
    throw ServerError("filename cannot be empty", ReturnCode::WrongFilePath);
  }

  // memcpy() copies n bytes from source to destination memory
  std::memcpy(
    filename.data(),
    payload + sizeof(CipheredStartPacketHeader),
    filename_len
  );

  // Initialize cipher with encryption key and IV from packet
  bool is_init_ok = cipher->DecryptInit(encryption_key, iv);
  
  if (!is_init_ok){
    throw ServerError("Decrypt init failed", ReturnCode::CryptoError);
  }

  // Create output file in current working directory
  bool is_file_opened = file_writer->open(filename);
  if (!is_file_opened){
    throw ServerError("no file", ReturnCode::RuntimeError);
  }

  isStartPacketSent = true;
  return ReturnCode::OK;
}

int Server::ProcessEndPacket(const unsigned char*payload){
  if (!isStartPacketSent)
  {
    throw std::runtime_error("end packed processed before start packet");
  }

  std::vector<unsigned char> buffer;
  // Finalize decryption - handles padding and any remaining partial blocks
  bool isDecryptFinalOkay = cipher->DecryptFinal(buffer);

  if (!isDecryptFinalOkay){
    throw ServerError("Decrypt final failed", ReturnCode::CryptoError);
  }

  // Write any remaining decrypted data
  if (!buffer.empty())
  {
    file_writer->append(buffer.data(), buffer.size());
  }

  // Clean up resources and reset state
  file_writer->close();
  delete file_writer;
  delete cipher;
  isStartPacketSent = false;

  last_sequence_number++;
  return ReturnCode::OK;
}


int Server::SendAck(uint32_t seq_to_ack, int &sock_v4, int &sock_v6,sockaddr_storage&source_address, socklen_t &addr_len)
{
    // Determine ICMP header size based on IP version
    size_t icmp_header_size = is_ipv4 ? sizeof(icmphdr) : sizeof(icmp6_hdr);
    size_t total_packet_size = icmp_header_size + sizeof(CipheredAckPacketHeader);

    std::vector<unsigned char> packet(total_packet_size, 0);

    // Build custom ACK payload after ICMP header
    CipheredAckPacketHeader *ack_payload = reinterpret_cast<CipheredAckPacketHeader*>(packet.data() + icmp_header_size);
    // htons() converts 16-bit value from host to network byte order (big-endian)
    ack_payload->protocol_id = htons(PROTOCOL_ID);
    ack_payload->code = ACK_PACKET_TYPE; // Custom code for ACK packet
    // htonl() converts 32-bit value from host to network byte order
    ack_payload->sequence_number_acked = htonl(seq_to_ack);

    // Build ICMP header as Echo Reply packet
    if (is_ipv4)
    {
        struct icmphdr *icmp_header = (struct icmphdr *)packet.data();
        icmp_header->type = ICMP_ECHOREPLY; // Type 0 = Echo Reply
        icmp_header->code = 0;
        icmp_header->un.echo.id = htons(PROCESS_ID); // Match client's process ID
        icmp_header->un.echo.sequence = htons((uint16_t)seq_to_ack); // ICMP sequence number
        icmp_header->checksum = 0;
        // Calculate checksum over entire ICMP packet
        icmp_header->checksum = Utils::CalculateChecksum(packet.data(), total_packet_size);
    }
    else
    {
        struct icmp6_hdr *icmp6_header = (struct icmp6_hdr *)packet.data();
        icmp6_header->icmp6_type = ICMP6_ECHO_REPLY; // Type 129 = Echo Reply for IPv6
        icmp6_header->icmp6_code = 0;
        icmp6_header->icmp6_id = htons(PROCESS_ID);
        icmp6_header->icmp6_seq = htons((uint16_t)seq_to_ack);
        icmp6_header->icmp6_cksum = 0; // IPv6 checksum calculation is more complex
    }

    // Select appropriate socket based on IP version
    int sock_to_use = is_ipv4 ? sock_v4 : sock_v6;
    
    if (sock_to_use < 0) {
        std::cerr << "Warning: Cannot send ACK, socket is not open." << std::endl;
        return ReturnCode::SocketError;
    }

    // sendto() sends data to specific address through socket
    ssize_t status = sendto(sock_to_use, packet.data(), total_packet_size, 0,
                            (struct sockaddr *)&source_address, addr_len);

    if (status < 0)
    {
        std::cerr << "Warning: Failed to send ACK for seq " << seq_to_ack << std::endl;
    } 
    else if (is_verbose_mode)
    {
        std::cout << "Sent ACK for seq=" << seq_to_ack << std::endl;
    }

    return ReturnCode::OK;
}


int Server::SendError(const TransferError& e,int &sock_v4, int &sock_v6, sockaddr_storage&source_address, socklen_t &addr_len)
{
  size_t icmp_header_size = is_ipv4 ? sizeof(icmphdr) : sizeof(icmp6_hdr);
  
  // Calculate total packet size: ICMP header + error header + error message string
  int error_code = e.code();
  std::string error_msg = e.what();
  size_t error_msg_len = error_msg.length();
  size_t total_packet_size = icmp_header_size + sizeof(ErrorPacketHeader) + error_msg_len;

  std::vector<unsigned char> packet(total_packet_size, 0);

  // Build custom ERROR payload after ICMP header
  ErrorPacketHeader *error_payload = reinterpret_cast<ErrorPacketHeader*>(packet.data() + icmp_header_size);
  error_payload->protocol_id = htons(PROTOCOL_ID);
  error_payload->code = ERROR_PACKET_TYPE; // Custom code for ERROR packet
  error_payload->error_code = htonl(error_code); // Convert error code to network byte order
  error_payload->error_msg_length = htons(error_msg_len); // Length of error message string

  // memcpy() copies error message string after header
  std::memcpy(packet.data() + icmp_header_size + sizeof(ErrorPacketHeader),
              error_msg.data(),
              error_msg_len);

  // Build ICMP header as Echo Reply packet
  if (is_ipv4)
  {
      struct icmphdr *icmp_header = (struct icmphdr *)packet.data();
      icmp_header->type = ICMP_ECHOREPLY;
      icmp_header->code = 0;
      icmp_header->un.echo.id = htons(PROCESS_ID);
      icmp_header->un.echo.sequence = 0; 
      icmp_header->checksum = 0;
      icmp_header->checksum = Utils::CalculateChecksum(packet.data(), total_packet_size);
  }
  else
  {
      struct icmp6_hdr *icmp6_header = (struct icmp6_hdr *)packet.data();
      icmp6_header->icmp6_type = ICMP6_ECHO_REPLY;
      icmp6_header->icmp6_code = 0;
      icmp6_header->icmp6_id = htons(PROCESS_ID);
      icmp6_header->icmp6_seq = 0;
      icmp6_header->icmp6_cksum = 0; 
  }

  // Select appropriate socket based on IP version
  int sock_to_use = is_ipv4 ? sock_v4 : sock_v6;
  
  if (sock_to_use < 0) {
      std::cerr << "Warning: Cannot send ERROR, socket is not open." << std::endl;
      return ReturnCode::SocketError;
  }

  // sendto() transmits error packet to client
  ssize_t status = sendto(sock_to_use, packet.data(), total_packet_size, 0,
                          (struct sockaddr *)&source_address, addr_len);

  if (status < 0)
  {
      std::cerr << "Warning: Failed to send ERROR packet to client." << std::endl;
  }
  else if (is_verbose_mode)
  {
      std::cout << "Sent ERROR packet to client (code=" << error_code << ", msg=" << error_msg << ")." << std::endl;
  }

  return ReturnCode::OK;
}