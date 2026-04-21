/**
 * @author Dalibor Detko xdetkod00
 * @name utils.cpp
 */
#include "utils.h"

unsigned short Utils::CalculateChecksum(const void *data, int data_len)
{
  // Cast data to 16 bit unsigned short pointer for word by word processing
  unsigned short *buffer = (unsigned short *)data;
  unsigned int sum = 0;
  unsigned short result;
  
  // Sum all 16 bit words in the data
  for (sum = 0; data_len > 1; data_len -= 2)
  {
    sum += *buffer; // Add current 16 bit word to sum
    buffer++; // Move to next 16 bit word
  }
  
  // Handle odd byte if data length is not multiple of 2
  if (data_len == 1)
  {
    // Cast remaining byte to unsigned char and add to sum
    sum += *(unsigned char *)buffer;
  }
  
  // Fold 32 bit sum into 16 bits by adding carry bits back
  // (sum >> 16) extracts upper 16 bits (carry), (sum & 0xFFFF) keeps lower 16 bits
  sum = (sum >> 16) + (sum & 0xFFFF);
  
  // Add any remaining carry from previous fold operation
  sum += (sum >> 16);
  
  // One's complement of the sum gives final checksum
  result = ~sum;
  return result;
}