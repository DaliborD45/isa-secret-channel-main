#ifndef CLIENT_H
#define CLIENT_H

#include <string>
#include <vector>
#include <array>

// We will fetch 64*1024 = 65,536 Bytes from file, or maybe 16 * 1024 = 16384 Bytov

class Client
{
public:
  // Constructor
  Client(std::string encryption_key, std::string IPAddress);

  /**
   * @brief main method for starting Client logic
   * decided to make this separate function, in case you want to start multiple clients
   */
  int ProcessFile(std::string filePath);

private:
  std::string encryption_key;
  std::string IPAddress;

  /**
   * @brief Opens file for the reading
   */
  int OpenFile(const std::string &filename, std::ifstream &file);

  /**
   * @brief creates ICMP packet, adds cyphered data into payload,
   * with additional header, that is defined by custom protocol
   */
  int CreateDataPacket(unsigned char *payload,uint16_t payload_length,int &seqeunce_number, int &sock_fd);


  /**
   * @brief creates first starting packet of custom protocol
   */
  int CreateStartPacket(std::array<unsigned char,16>iv, uint8_t filename_length,std::string filename, int sock_fd,int &sequence_number);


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
   * @brief Calculates checksum for the packet that serves as confirmation
   * that packet arrived uncorrupted
   */
  unsigned short CalculateChecksum(void *b, int len);

  /**
   * @brief Generates a cryptographically secure 16-byte Initialization Vector (IV).
   * * @param iv A reference to a vector that will be filled with the 16 random bytes.
   * @return true if the IV was generated successfully, false otherwise.
   */
  bool GenerateInitialVector(std::array<unsigned char, 16> &iv);

  /**
   * @brief Sends packet to server
   */
  int SendPacket(unsigned char *packet, int packet_len, int sock_fd);

  /**
   * @brief Encrypts plaintext using AES-256-CBC.
   * @param plaintext The data to be encrypted.
   * @param plaintext_len The length of the plaintext data.
   * @param key The encryption key (must be 32 bytes for AES-256).
   * @param iv The initialization vector (must be 16 bytes).
   * @param ciphertext A buffer to hold the encrypted data. Must be at least plaintext_len + AES_BLOCK_SIZE.
   * @return The length of the ciphertext, or a negative value if an error occurred.
   */
  int EncryptMessage(
    unsigned char *plaintext, int plaintext_len,
    unsigned char *key,
    int key_len,
    unsigned char *iv,
    unsigned char *ciphertext);

};

#endif // CLIENT_H
