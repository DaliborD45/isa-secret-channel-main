#include <iostream>
#include <vector>
#include <string>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <unistd.h> // for close()
#include <fstream>
#include <cstring>

// Custom h files
#include "server.h"
#include "secret.h"
#include "errors.h"
#include "filewriter.h"
#include "cipher.h"

// Openssl
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>


// Pomocná funkcia na výpis hex dát
template<typename Container>
void print_data(const std::string& label, const Container& data, bool as_string = false) {
  std::cout << label << " (" << data.size() << " bytes): ";

  if (as_string) {
      // Ak chceme výpis ako string, použijeme std::cout.write
      // Je to efektívny spôsob, ako vypísať buffer presne danej dĺžky.
      std::cout.write(reinterpret_cast<const char*>(data.data()), data.size());
  } else {
      // Ak chceme výpis ako hex (predvolené správanie)
      for (unsigned char byte : data) {
          std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte) << " ";
      }
  }
  std::cout << std::dec << std::endl;
}



Server::Server(std::string encryption_key, std::string IPAddress)
  :encryption_key(encryption_key),IPAddress(IPAddress)
{
  std::cout << "Server initialized with IP: " << IPAddress << " and encryption key: " << encryption_key << std::endl;
};

int Server::StartListen()
{
  int socket_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  if (socket_fd < 0)
  {
    perror("socket failed");
    return 1;
  }
  std::ofstream outfile;
  
  std::vector<unsigned char> buffer(MAXIMUM_TRANSITION_UNIT); // Buffer for one full Ethernet packet
  
  struct sockaddr_in source_address;
  socklen_t addr_len = sizeof(source_address);

  std::vector<unsigned char>file_chunk_buffer;
  file_chunk_buffer.reserve(FILE_CHUNK); 
  int addedData = 0;

  while (true)
  {
   
    // THIS IS THE BLOCKING CALL
    // Your program will pause here indefinitely and wait for a packet.
    // It uses almost no resources while waiting.
    int bytes_received = recvfrom(socket_fd, buffer.data(), buffer.capacity(), 0,
                                  (struct sockaddr *)&source_address, &addr_len);

    if (bytes_received < 0)
    {
      perror("recvfrom failed");
      // In a real server, you might want to continue, but for this project, we can break.
      break;
    }

    
    // Resize the buffer to the actual size of the received data
    buffer.resize(bytes_received);

    // Now, pass the packet to your logic function
    ProcessPacket(buffer,file_chunk_buffer,addedData);

    buffer.resize(MAXIMUM_TRANSITION_UNIT); //TODO: this is quite dangerous
  }

  close(socket_fd);
  return 0;
}


int Server::ProcessPacket(const std::vector<unsigned char> &packet_buffer,std::vector<unsigned char> &file_chunk_buffer, int &addedData)
{
  //this is here, because in my test machine i also got ip in the packet
  int packetByteShift = 0;
  if (packet_buffer[0] == 0x45)
  {
    packetByteShift = 20;
  }
  const icmphdr *icmp_header = reinterpret_cast<const icmphdr*>(packet_buffer.data()+packetByteShift);
  
  uint8_t type = icmp_header->type;
  uint8_t code = icmp_header->code;
  // uint16_t checksum = ntohs(icmp_header->checksum);

  if (type != ICMP_ECHO){
    return ReturnCode::OK;
  };

  if (code != 0)
  {
    return ReturnCode::OK;
  }

  //TODO: check checksum also
  //TODO: add to check if the packet is in correct order

   

  const unsigned char* payload = packet_buffer.data() + packetByteShift + sizeof(icmphdr);
  const CipheredPacketBaseHeader* custom_header = reinterpret_cast<const CipheredPacketBaseHeader*>(payload);

  uint16_t protocol_id = ntohs(custom_header->protocol_id);

  if (protocol_id != PROTOCOL_ID)
  {
    return ReturnCode::OK;
  }

  uint8_t custom_header_code = custom_header->code;


  if (custom_header_code == DATA_PACKET_TYPE){
    ProcessDataPacket(payload, file_chunk_buffer, addedData, false);
    return custom_header_code;
  }
  else if (custom_header_code == START_PACKET_TYPE)
  {
    ProcessStartPacket(payload);
    return custom_header_code;
  }
  else if (custom_header_code == END_PACKET_TYPE)
  {
    DecryptData(file_chunk_buffer);
    ProcessEndPacket(payload);
    return custom_header_code;
  }
  else{
    std::cout << "Wrong protocol code, supported values: [0,1,2]";
    return ReturnCode::CorruptedPacket;
  }


  return ReturnCode::OK;
}

int Server::DecryptData(std::vector<unsigned char> &file_chunk_buffer)
{
  std::vector<unsigned char>plaintext;
  std::cout << "file_chunk_buffer size is xd" << file_chunk_buffer.size() << std::endl;
  try
  {
    int isOK = m_cipher->DecryptUpdate(file_chunk_buffer, plaintext);
    print_data("data of plaintext are", plaintext, true);

    if (!isOK){
      return ReturnCode::OpenSSlError;
    }

    if (!plaintext.empty())
    {
      m_file_writer->append(plaintext.data(),plaintext.size());
      file_chunk_buffer.clear();
    }
    return ReturnCode::OK;
  
  }
  catch(const std::exception& e)
  {
    perror("something is wrong with decryption");
    return ReturnCode::OpenSSlError;
  }

  return ReturnCode::OK;
}

int Server::ProcessDataPacket(const unsigned char*payload, std::vector<unsigned char> &file_chunk_buffer, int &addedData, bool isFileEnded){

  const CipheredDataPacketHeader* packet = reinterpret_cast<const CipheredDataPacketHeader*>(payload);
  uint16_t  ciphered_data_length = ntohs(packet->ciphered_data_length);

  const unsigned char *packet_payload = payload + sizeof(CipheredDataPacketHeader);


  file_chunk_buffer.insert(
    file_chunk_buffer.end(),
    packet_payload,
    packet_payload + ciphered_data_length
  );

  addedData += ciphered_data_length;
  std::cout << "data were added, now we have " << addedData << std::endl;
  if (!isFileEnded && addedData < FILE_CHUNK)
  {
    return ReturnCode::OK;
  }

  DecryptData(file_chunk_buffer);
  return ReturnCode::OK;
}


int Server::ProcessStartPacket(const unsigned char*payload){
  m_file_writer = new FileWriter();
  m_cipher = new Cipher();

  const CipheredStartPacketHeader *packet = reinterpret_cast<const CipheredStartPacketHeader*>(payload);
  uint8_t filename_len = packet->filename_len;
  iv = packet->iv;
  // print_data("in processStarpacket",iv, true);
  // std::cout << "filename len is " << (int)filename_len << std::endl;
  std::vector<unsigned char>filename(filename_len,0);
  
  std::memcpy(
    filename.data(),
    packet + sizeof(CipheredStartPacketHeader),
    filename_len
  );

  // print_data("filename is ",filename,true);

  m_cipher->DecryptInit(encryption_key, iv);

  m_file_writer->open(filename);
  return ReturnCode::OK;
}

int Server::ProcessEndPacket(const unsigned char*payload){
  // const CipheredEndPacketHeader* packet = reinterpret_cast<const CipheredEndPacketHeader*>(payload);
  std::vector<unsigned char> buffer;
  bool isDecryptFinalOkay = m_cipher->DecryptFinal(buffer);

  if (!isDecryptFinalOkay){
    perror("somethign went wrong during last decryption");
    return ReturnCode::OpenSSlError;
  }

  print_data("buffer at the end is ", buffer,true);

  if (!buffer.empty())
  {
    m_file_writer->append(buffer.data(), buffer.size());
  }

  m_file_writer->close();
  delete m_file_writer;
  delete m_cipher;
  return ReturnCode::OK;
}

/**
 * TODO:
 * 1. Receiving ICMP packets - TO DO
 * 2. Check packet type and code - TO DO
 * 3. co ak posle end pred start, co ak posle iny end pred start, etc.
 * 4. mozne rozsirenie, paralelne zapisovat viacero suborov
 */