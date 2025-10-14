#define _DEFAULT_SOURCE // Keep this as the first line

// Standard C++ Libraries
#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <optional>
#include <array>
#include <cstring>
#include <unistd.h>
// Networking Libraries for Linux
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>

// OpenSSL Libraries
#include <openssl/aes.h>
#include <openssl/conf.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

// Custom Project Headers
#include "client.h"
#include "secret.h"
#include "errors.h"
#include "cipher.h"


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


Client::Client(std::string encryption_key, std::string IPAddress)
{
  this->encryption_key = encryption_key;
  this->IPAddress = IPAddress;
}

bool Client::GenerateInitialVector(std::array<unsigned char, 16> &iv)
{
  // if (RAND_bytes(iv.data(), iv.size()) != 1)
  // {
  //   std::cerr << "Error: Failed to generate random IV." << std::endl;
  //   return false;
  // }

  // return true;
  const unsigned char printable_start = 32;  // space
  const unsigned char printable_end = 126;   // tilde (~)
  const int printable_range = printable_end - printable_start + 1;

  std::vector<unsigned char> buffer(iv.size());

  // Generate raw random bytes first
  if (RAND_bytes(buffer.data(), buffer.size()) != 1)
  {
      std::cerr << "Error: Failed to generate random bytes." << std::endl;
      return false;
  }

  // Map each byte to printable ASCII range
  for (size_t i = 0; i < buffer.size(); ++i)
  {
      iv[i] = static_cast<unsigned char>(printable_start + (buffer[i] % printable_range));
  }

  return true;

}

int Client::OpenFile(const std::string &filename, std::ifstream &file)
{
  file.open(filename, std::ios::binary);

  // Check if the open operation failed
  if (!file.is_open())
  {
    std::cerr << "Error: Could not open file '" << filename << "'" << std::endl;
    return ReturnCode::WrongFilePath;
  }

  return ReturnCode::OK;
}



int Client::ProcessFile(std::string filePath)
{
  // Sequence number for packets
  int sequence_number = 0;
  
  //cipher object handling encryption
  Cipher cipher;

  //handling initial vector
  std::array<unsigned char,16> iv;

  //for file
  std::ifstream file;

  //here, we store 16kb chunks of data
  std::vector<unsigned char>fileContentBuffer(FILE_CHUNK);

  // Creates socket, that will be used when sending packets
  int sock_fd;
  sock_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  
  if (sock_fd < 0)
  {
    perror("Packet was not initialized");
    return ReturnCode::SOCKET_ERROR; 
  }
  
  Client::GenerateInitialVector(iv);

  int status = OpenFile(filePath, file);

  if (status != ReturnCode::OK)
  {
    return status;
  }

  //extract file path
  std::string full_path = filePath;
  size_t last_slash_pos = full_path.find_last_of("/\\");
  std::string filename = full_path.substr(last_slash_pos + 1);

  // Create start packet, then we will send whole file
  CreateStartPacket(iv,filename.length(), filename, sock_fd, sequence_number);
  
  bool isOkay = cipher.EncryptInit(encryption_key, iv);
  if (!isOkay){
    perror("something went wrong");
    return ReturnCode::OpenSSlError;
  }

  while (file.read(reinterpret_cast<char*>(fileContentBuffer.data()), fileContentBuffer.size()) || file.gcount() > 0)
  {
    //read bytes from file
    std::size_t bytes_read = file.gcount();
    std::cout << "i have read " << bytes_read<< " in chunk number" << sequence_number << std::endl;

    if (bytes_read == 0) continue;

    fileContentBuffer.resize(bytes_read);

    std::vector<unsigned char>ciphertext(fileContentBuffer.size() + EVP_MAX_BLOCK_LENGTH,0);

    bool isEncryptionUpdateOkay = cipher.EncryptUpdate(fileContentBuffer, ciphertext);
    // print_data("fileContentBuffer ",fileContentBuffer,true);
    // print_data("ciphertext ",ciphertext,false);
    // std::cout << "ciphertextsize " <<ciphertext.size() << std::endl;

    if (!isEncryptionUpdateOkay)
    {
      perror("Encryption failed");
      return ReturnCode::EncryptionFailed;
    }
    print_data("iv is", iv, true);  
    size_t offset = 0;

    while (offset < ciphertext.size())
    {
      const size_t payload_size = std::min((size_t)PAYLOAD_SIZE, ciphertext.size() - offset);
      std::cout << "offset is " << offset << std::endl;
      
      std::vector<unsigned char> payload_chunk(
        ciphertext.begin() + offset, 
        ciphertext.begin() + offset + payload_size
      );

      std::cout << "payload chunk of packet " << sequence_number << "is " << payload_chunk.size() << std::endl;

      CreateDataPacket(payload_chunk.data(), payload_chunk.size(), sequence_number, sock_fd);

      offset += payload_size;
    }
  }
  bool isOkayFinal = cipher.EncryptFinal(fileContentBuffer);
  std::cout << "fileContentBuffer.size at final " << fileContentBuffer.size() << std::endl;
  
  if(!isOkayFinal){
    perror("EncryptFinal went wrong: ");
    return ReturnCode::OpenSSlError;
  }

  if (fileContentBuffer.size() > 0)
  {
    print_data("ciphertext end is",fileContentBuffer);
    CreateDataPacket(fileContentBuffer.data(), fileContentBuffer.size(), sequence_number, sock_fd);
  }

  //send end packet, with additional checks
  CreateEndPacket(0, filename.length(), filename,sequence_number, sock_fd);
  close(sock_fd);
  file.close();
  return ReturnCode::OK;
}

unsigned short Client::CalculateChecksum(void *data, int data_len)
{
  // Cast to unsigned short, since we want to move in memory by 2 bytes
  unsigned short *buffer = (unsigned short *)data;

  // Sum has to be 32 bit, because two 16 bit numbers can overflow 16 bit
  unsigned int sum = 0;
  unsigned short result;

  for (sum = 0; data_len > 1; data_len -= 2)
  {
    //Add value, where pointer is pointing
    sum += *buffer;

    //Move pointer by 16 bits
    buffer++;
  }

  // If total length of buffer is odd number, it means we have still 8 bits we need to count in
  if (data_len == 1)
  {
    sum += *(unsigned char *)buffer;
  }

  // Folding
  sum = (sum >> 16) + (sum & 0xFFFF);
  sum += (sum >> 16);

  // Here we do ones complement 
  result = ~sum;
  return result;
}

int Client::CreateEndPacket(uint8_t checksum, uint8_t filename_length, std::string filename, int &sequence_number, int sock_fd)
{
  int total_packet_size = sizeof(icmphdr) + sizeof(CipheredEndPacketHeader) + filename_length;

  std::vector<unsigned char>packet(total_packet_size,0);

  struct CipheredEndPacketHeader *protocol_packet_header =  reinterpret_cast<CipheredEndPacketHeader*>(packet.data() + sizeof(icmphdr));

  protocol_packet_header->protocol_id = htons(PROTOCOL_ID);
  protocol_packet_header->code = END_PACKET_TYPE;

  protocol_packet_header->filename_len = filename_length;
  protocol_packet_header->checksum = 0x00;

  std::memcpy(
    packet.data() + sizeof(icmphdr) + sizeof(CipheredEndPacketHeader),
    filename.data(),
    filename_length
  );

  CreateIcmpPacket(packet.data(), total_packet_size, sequence_number);

  SendPacket(packet.data(), total_packet_size, sock_fd);
  return ReturnCode::OK;
}


int Client::CreateStartPacket(std::array<unsigned char,16>iv, uint8_t filename_length, std::string filename, int sock_fd, int &sequence_number)
{
  int total_packet_size = sizeof(icmphdr) + sizeof(CipheredStartPacketHeader) + filename_length;

  std::vector<unsigned char>packet(total_packet_size,0);

  struct CipheredStartPacketHeader *protocol_packet_header =  reinterpret_cast<CipheredStartPacketHeader*>(packet.data() + sizeof(icmphdr));

  protocol_packet_header->protocol_id = htons(PROTOCOL_ID);
  protocol_packet_header->code = START_PACKET_TYPE;
  
  print_data("iv is ",iv,true);

  protocol_packet_header->iv = iv;
  protocol_packet_header->filename_len = filename_length;
  
  std::memcpy(
    packet.data() + sizeof(icmphdr) + sizeof(CipheredStartPacketHeader), // Cieľ: adresa hneď za ICMP hlavičkou
    filename.data(),         // Zdroj: náš pripravený protokol
    filename_length          // Dĺžka: presná veľkosť nášho protokolu
  );

  CreateIcmpPacket(packet.data(), total_packet_size,sequence_number);

  SendPacket(packet.data(),total_packet_size, sock_fd);
  return ReturnCode::OK;
}

int Client::CreateIcmpPacket(unsigned char *packet, int total_packet_size, int &sequence_number)
{

  struct icmphdr *icmp_header = (struct icmphdr *)packet;

  // Vyplnění hlavičky pro Echo Request
  icmp_header->type = ICMP_ECHO; // Hodnota 8, you dont have to do htons, because its only 1 byte
  icmp_header->code = 0;
  icmp_header->un.echo.id = htons(12345);   // Identifikátor (převedený na network byte order)
  icmp_header->un.echo.sequence = htons((uint16_t)sequence_number); // Pořadové číslo 1
  icmp_header->checksum = 0;

  icmp_header->checksum = CalculateChecksum(packet, total_packet_size); //Calculating for whole payload (our whole protocol)
  
  // Increment sequence number for next packet
  sequence_number++;

  return ReturnCode::OK;
}

int Client::CreateDataPacket(unsigned char *payload,uint16_t payload_length,  int &sequence_number, int &sock_fd)
{
  // Here we create payload, defined by our protocol
  std::cout << "sizeof(CipheredDataPacketHeader)" << sizeof(CipheredDataPacketHeader) << std::endl;
  std::cout << "payload_length" << payload_length << std::endl;
  std::cout << "sizeof(icmphdr)" << sizeof(icmphdr) << std::endl;

  int protocol_packet_size = sizeof(CipheredDataPacketHeader) + payload_length;
  std::cout << "sizeof(protocol_packet_size)" << protocol_packet_size << std::endl;

  int total_packet_size = sizeof(icmphdr) + protocol_packet_size;

  //Here we create ICMP packet
  std::vector<unsigned char>packet(total_packet_size,0);
  std::cout << "payload_length is " << payload_length << std::endl;

  struct CipheredDataPacketHeader *protocol_packet_header =  reinterpret_cast<CipheredDataPacketHeader*>(packet.data() + sizeof(icmphdr));

  protocol_packet_header->protocol_id = htons((uint16_t)PROTOCOL_ID);
  protocol_packet_header->code = DATA_PACKET_TYPE;

  protocol_packet_header->sequence_number = htonl(sequence_number);
  protocol_packet_header->ciphered_data_length = htons(payload_length);
   
  std::memcpy(
    packet.data() + sizeof(icmphdr) + sizeof(CipheredDataPacketHeader),
    payload,          
    payload_length           
  );

  CreateIcmpPacket(packet.data(), total_packet_size,sequence_number);

  SendPacket(packet.data(),total_packet_size, sock_fd);
  return ReturnCode::OK;
}

int Client::SendPacket(unsigned char *packet, int packet_len, int sock_fd)
{
  std::cout << "packet len is"<< packet_len << std::endl;
  const char *destination_ip = "127.0.0.1"; // IP adresa ze zadání
  struct sockaddr_in dest_addr;

  dest_addr.sin_family = AF_INET;
  dest_addr.sin_port = 0; // Port se u ICMP nepoužívá
  inet_pton(AF_INET, destination_ip, &dest_addr.sin_addr);

  ssize_t status = sendto(sock_fd, packet, packet_len, 0, (struct sockaddr *)&dest_addr, sizeof(dest_addr)) < 0;
  if (status)
  {
    perror("Odosielanie štartovacieho paketu zlyhalo");
    std::cout << "Packet was not sent" << std::endl;
    return ReturnCode::PacketNotSent;
  }
  return ReturnCode::OK;
}


/**
 * nedokaze sa server zotavit s erroru
 */


 /**
  * odosielame nejaky maly string -> DONE
  * odosielanie vacsieno stringu -> TODO
  * odosielanie 2 a viac malych stringov -> TODO
  * odosielanie ultra velkych stringov -> TODO
  */