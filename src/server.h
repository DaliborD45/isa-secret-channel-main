#ifndef SERVER_H
#define SERVER_H

#include <string>
#include <vector>
#include <array>
#include "filewriter.h"
#include "cipher.h"

class Server
{
public:
  Server(std::string encryption_key, std::string IPAddress);

  int StartListen();

private:
  std::string encryption_key;
  std::string IPAddress;
  std::array<unsigned char,16> iv;
  FileWriter* m_file_writer;
  Cipher* m_cipher;

  int ProcessPacket(const std::vector<unsigned char>&packet_buffer,std::vector<unsigned char> &file_chunk_buffer, int &addedData);


  int ProcessDataPacket(const unsigned char*payload,std::vector<unsigned char> &file_chunk_buffer, int &addedData,bool isFileEnded);

  int ProcessStartPacket(const unsigned char*payload);
  
  int ProcessEndPacket(const unsigned char*payload);

  int DecryptData(std::vector<unsigned char> &file_chunk_buffer);

};

#endif // SERVER_H
