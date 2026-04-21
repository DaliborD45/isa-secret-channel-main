/**
 * @author Dalibor Detko xdetkod00
 * @name secret.h
 */
#ifndef SECRET_H
#define SECRET_H

#include <array>
#include <set>
#include <iomanip> 
#include <iostream>
#include <vector>
#include <string>
#include "client.h"
#include "server.h"
#include "errors.h"
#include "cipher.h"
#include <netdb.h>     
#include <arpa/inet.h> 
#include <cstring>     
#include <openssl/evp.h>
#include <openssl/sha.h> 

#define PROTOCOL_ID 125
#define START_PACKET_TYPE 1
#define DATA_PACKET_TYPE 2
#define END_PACKET_TYPE 3
#define ACK_PACKET_TYPE 4
#define ERROR_PACKET_TYPE 5
#define MAXIMUM_TRANSITION_UNIT 1500

// Defined by MTU
#define PAYLOAD_SIZE 1280 
#define FILE_CHUNK 16384 // 16 * 1024 = 16KB

//This tells compiler not to do additional padding
#pragma pack(push, 1)

/**
 *@brief Here are defined structures for our custom protocol that will handle file cipher 
 */

 struct CipheredPacketBaseHeader
{
  uint16_t protocol_id; //Defines which protocol are we using, static for this project
  uint8_t code; // 1,2,3,4,5
  uint16_t total_packet_size;
};

struct CipheredStartPacketHeader : CipheredPacketBaseHeader
{
  std::array<unsigned char,16> iv;
  uint8_t filename_len;
};

struct CipheredDataPacketHeader : CipheredPacketBaseHeader
{
  uint32_t sequence_number;
  uint16_t ciphered_data_length;
  uint16_t checksum;
};

struct CipheredEndPacketHeader : CipheredPacketBaseHeader
{
  uint8_t filename_len;
};

struct CipheredAckPacketHeader : CipheredPacketBaseHeader
{
  uint32_t sequence_number_acked; 
};

struct ErrorPacketHeader:CipheredPacketBaseHeader
{
  uint32_t error_code;
  uint16_t error_msg_length;
};


#pragma pack(pop)
#endif