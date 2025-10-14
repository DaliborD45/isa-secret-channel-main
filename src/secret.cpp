#include <iostream>
#include <vector>
#include <string>
#include "client.h"
#include "server.h"
#include "errors.h"
#include <netdb.h>     // For getaddrinfo()
#include <arpa/inet.h> // For inet_ntop()
#include <cstring>     // For memset()
/**
 * AES, symetricka blokova sifra, blokova - pevne dana velkost bloku 128 bitov
 */

/**
 * Navrh, ako sa bude sifrovat, co treba sifrovat, ako sa to bude posielat
 *
 * 1. zpracuje vstupne argumenty
 *
 * 2. nacita subor
 * a) subor budem nacitavat po mensich kuskoch (napr 5kb) aby som nepretazil ramku,
 * b) nasledne zavolam sifru, ta to rozdeli na 128 bitove chunky, vrati mi to
 * c) potom to budem posielat max 1500B ako je standartna siet, aby som dodrzal MTU
 *
 * 3. zasifruje ho
 * a) pouzijem OPENSSL kniznicu, ktora mi to zasifruje
 *
 *
 *
 * 4. posle skrz ICMP na zvolenu IP adresu
 * a) potrebujem nadizajnovat vlastny protokol, ktory riesi niekolko problemov
 *    - v akom poradi ich mam precitat
 *    - chyba tam nejaka sprava (napisane v zadani, ze mozem uvazovat ze packet sa nestrati)
 *    - je to posledny packet ?
 *
 * b) ICMP sluzi len ako container
 *
 */

std::string encryption_key = "xdetkod000000000";

// TODO:Implement
void SetupGracefulShutdown();

/**
 * @brief transforms DNS name, into coresponding IP address, if possible, otherwise return error
 */
int ResolveHostName(std::string hostname, std::string &ip_address)
{
  // Check if the input is already a valid IPv4 address
  struct sockaddr_in sa;
  if (inet_pton(AF_INET, hostname.c_str(), &(sa.sin_addr)) == 1)
  {
    ip_address = hostname;
    return ReturnCode::OK;
  }

  // DNS lookup for ipv4
  struct addrinfo hints;
  struct addrinfo *result;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_RAW;

  int status = getaddrinfo(hostname.c_str(), NULL, &hints, &result);
  if (status != 0)
  {
    fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(status));
    return ReturnCode::WrongArgument;
  }

  // Extract the first IP from the results.
  struct sockaddr_in *ipv4 = (struct sockaddr_in *)result->ai_addr;
  char ip_str_buffer[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &(ipv4->sin_addr), ip_str_buffer, sizeof(ip_str_buffer));

  ip_address = ip_str_buffer;

  freeaddrinfo(result);

  return ReturnCode::OK;
}

/**
 * @brief parses arguments defined by the assignment
 * -r : file, which will be proccessed by client
 * -l : defines whether we are calling server or client
 * -s : defines host, where we will send requests
 * NOTE: works only for IPV4 atm
 */
int ParseArguments(int argc, char *argv[], bool &is_server, std::string &ip_address, std::string &file_path)
{
  // Check if any arguments were given
  if (argc < 2)
  {
    std::cerr << "Error: No arguments were provided" << std::endl;

    std::cerr << "Usage: ./secret -r <file> -s <host>  OR  ./secret -l" << std::endl;

    return ReturnCode::NoArguments;
  }
  // Convert to structure, that is easily manipulatable
  std::vector<std::string> args(argv + 1, argv + argc);

  // Loop through arguments
  for (size_t i = 0; i < args.size(); ++i)
  {
    if (args[i] == "-l")
    {
      is_server = true;
    }
    //TODO: remove
    else if (args[i] == "f")
    {
      if (i + 1 < args.size())
      {
        i++;
      }
      else
      {
        std::cerr << "Error: -f option requires a file path" << std::endl;
        return ReturnCode::NoArguments;
      }
    
    }
    else if (args[i] == "-r") // path to the file
    {
      if (i + 1 < args.size())
      {
        file_path = args[i + 1];
        i++; // Increment i to skip the next element since we've processed it
      }
      else
      {
        std::cerr << "Error: -r option requires a file path" << std::endl;
        return ReturnCode::NoArguments;
      }
    }
    else if (args[i] == "-s")
    {
      // The next argument should be the hostname/IP
      if (i + 1 < args.size())
      {
        std::string host_name = args[i + 1];
        int status = ResolveHostName(host_name, ip_address);

        if (status != ReturnCode::OK)
        {
          return status;
        }

        i++; // Increment i to skip the next element
      }
      else
      {
        std::cerr << "Error: -s option requires a hostname or IP address" << std::endl;
        return ReturnCode::NoArguments;
      }
    }
    else
    {
      std::cerr << "Error: Wrong argument was provided" << std::endl;

      return ReturnCode::WrongArgument;
    }
  }

  return ReturnCode::OK; // return OK if everything passed
}

int main(int argc, char *argv[])
{
  // Declare argument variables
  bool is_server = false;
  std::string ip_address;
  std::string file_path;
  std::string server_filename;

  int status = ParseArguments(argc, argv, is_server, ip_address, file_path);

  // Return error code if error occured in argument parsing
  if (status != ReturnCode::OK)
  {
    return status;
  }

  // Start main function based on arguments
  if (is_server)
  {
    Server server = Server(encryption_key, ip_address);
    server.StartListen();
  }
  else
  {
    Client client = Client(encryption_key, ip_address);
    try
    {
      client.ProcessFile(file_path);
    }
    catch (const std::system_error &e)
    {
      std::cerr << "Error: " << e.what() << std::endl;

      return ReturnCode::WrongArgument;
    }
  }

  return ReturnCode::OK;
}

/**
 * TODO:
 * 1. Argument parsing - DONE
 * 2. DNS and IP address parsing - DONE, but only for ipv4, TODO for ipv6
 */
