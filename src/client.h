/**
 * @author Dalibor Detko xdetkod00
 * @name client.h
 */
#ifndef CLIENT_H
#define CLIENT_H

#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <optional>
#include <array>
#include <cstring>
#include <signal.h>


// Networking Libraries for Linux
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>
#include <netinet/icmp6.h>
#include <poll.h>         
#include <netinet/ip.h>  

// OpenSSL Libraries
#include <openssl/aes.h>
#include <openssl/conf.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

// Custom Project Headers
#include "secret.h"
#include "errors.h"
#include "utils.h"
#include "cipher.h"

#define PROCESS_ID 12345



class Client
{
public:
  // Constructor
  Client(std::vector<unsigned char> &encryption_key, std::string destination_ip, bool is_verbose_mode);

  /**
   * @brief main method for starting Client logic
   * decided to make this separate function, in case you want to start multiple clients
   */
  int ProcessFile(std::string filePath);

private:
  std::vector<unsigned char>encryption_key;
  std::string destination_ip;
  bool is_ipv4;
  int icmp_header_size;
  bool is_verbose_mode;
  bool got_icmp_ack;

  /**
   * Extracts file name from path
   */
  void ExtractFilename(std::string file_path, std::string &filename);

  /**
   * @brief Opens file for the reading
   */
  int OpenFile(const std::string &filename, std::ifstream &file);

  /**
   * @brief creates ICMP packet, adds ciphered data into payload,
   * with additional header, that is defined by custom protocol
   */
  int CreateDataPacket(unsigned char *payload,uint16_t payload_length,int &seqeunce_number, int &sock_fd);


  /**
   * @brief creates first starting packet of custom protocol
   */
  int CreateStartPacket(std::array<unsigned char,16>iv,std::string filename, int sock_fd,int &sequence_number);


  /**
   * @brief creates ICMP header, and calculates checksum for the packet
   * NOTE: must be used, after the packet is filled with custom protocol data 
   */
  int CreateIcmpPacket(unsigned char *packet, int total_packet_size, int &sequence_number);


  /**
   * @brief creates last ending packet of custom protocol
   */
  int CreateEndPacket(uint8_t checksum, uint8_t filename_length, std::string filename, int &sequence_number, int sock_fd);

  /**
   * @brief Generates a cryptographically secure 16-byte Initialization Vector (IV).
   * * @param iv A reference to a vector that will be filled with the 16 random bytes.
   * @return true if the IV was generated successfully, false otherwise.
   */
  bool GenerateInitialVector(std::array<unsigned char, 16> &iv);

  /**
   * @brief Sends packet to server
   */
  int SendPacket(unsigned char *packet, int packet_len, int sock_fd, int &sequence_number);

  /**
   * @brief Waits for ICMP reply, so we can sync packet sending to server
   */
  int WaitForReply(int sock_fd, uint32_t expected_seq,sockaddr_storage&source_address, socklen_t &addr_len);
};

#endif // CLIENT_H
