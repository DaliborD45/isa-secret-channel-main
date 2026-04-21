/**
 * @author Dalibor Detko xdetkod00
 * @name server.h
 */
#ifndef SERVER_H
#define SERVER_H

#include <iostream>
#include <vector>
#include <string>
#include <unistd.h> 
#include <fstream>
#include <cstring>
#include <stdexcept> 

// Network libraries
#include <netinet/icmp6.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>         
#include <netinet/icmp6.h>   
#include <arpa/inet.h>     

// Custom h files
#include "secret.h"
#include "errors.h"
#include "filewriter.h"
#include "cipher.h"
#include "utils.h"

// Openssl
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

class Server
{
public:
    /**
     * @brief Constructor
     */
    Server(std::vector<unsigned char> &encryption_key, bool &is_verbose_mode);

    /**
     * @brief Starts the main server loop to listen for and process incoming packets.
     */
    int StartListen();

private:
    std::vector<unsigned char> encryption_key;
    std::array<unsigned char,16> iv;
    FileWriter* file_writer;
    Cipher* cipher;
    bool isStartPacketSent = false;
    uint32_t last_sequence_number = 0;
    bool is_verbose_mode;
    bool is_ipv4;

    /**
     * @brief Main entry point for packet processing
     */
    int ProcessPacket(const std::vector<unsigned char>&packet_buffer,std::vector<unsigned char> &file_chunk_buffer, int &addedData);

    /**
     * @brief Handles a decrypted DATA packet, buffering the file chunk for writing
     */
    int ProcessDataPacket(const unsigned char*payload,std::vector<unsigned char> &file_chunk_buffer, int &addedData);

    /**
     * @brief Handles a decrypted START packet, initializing the cipher and file writer
     */
    int ProcessStartPacket(const unsigned char*payload);
    
    /**
     * @brief Handles a decrypted END packet, finalizing and closing the output file
     */
    int ProcessEndPacket(const unsigned char*payload);

    /**
     * @brief Decrypts cipher data
     */
    int DecryptData(std::vector<unsigned char> &file_chunk_buffer, int &added_data);


    /**
     * @brief Sends ack to client
     */
    int SendAck(uint32_t seq_to_ack, int &sock_v4, int &sock_v6,sockaddr_storage&source_address, socklen_t &addr_len);

    /**
     * @brief Sends error to client
     */
    int SendError(const TransferError& e,int &sock_v4, int &sock_v6, sockaddr_storage&source_address, socklen_t &addr_len);

};


#endif // SERVER_H