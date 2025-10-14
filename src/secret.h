#include <iostream>
#include <vector>
#include <string>
#include <array>
#include <set>
#include <iomanip> // Potrebné pre std::hex, atď.
#include <vector>  // Alebo iný kontajner

#define PROTOCOL_ID 125
#define START_PACKET_TYPE 0
#define DATA_PACKET_TYPE 1
#define END_PACKET_TYPE 2
#define MAXIMUM_TRANSITION_UNIT 1500

// Defined by MTU
#define PAYLOAD_SIZE 1463 //TODO: tune this, based on header length -> 1500 is mtu, exclude IP ICMP and custom header
#define FILE_CHUNK 16384 // 16 * 1024 = 16KB

//This tells compiler not to do additional padding
#pragma pack(push, 1)


struct CipheredPacketBaseHeader
{
  // uint16_t type; 
  uint16_t protocol_id; //Defines which protocol are we using, static for this project
  uint8_t code; // 0,1,2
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
};

struct CipheredEndPacketHeader : CipheredPacketBaseHeader
{
  uint8_t filename_len;
  uint8_t checksum;
};


#pragma pack(pop)

