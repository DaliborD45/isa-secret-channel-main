/**
 * @author Dalibor Detko xdetkod00
 * @name secret.cpp
 */
#include "secret.h"

// Encryption key used for SHA256 hashing (login-based)
std::string encryption_key = "xdetkod00";


/**
 * @brief Resolves DNS hostname to IP address, or validates if input is already an IP
 */
int ResolveHostName(std::string hostname, std::string &ip_address)
{
    struct in_addr ipv4_addr;
    struct in6_addr ipv6_addr;
    
    // Check if input is already a valid IPv4 address
    if (inet_pton(AF_INET, hostname.c_str(), &ipv4_addr) == 1)
    {
        ip_address = hostname;
        return ReturnCode::OK;
    }
    
    // Check if input is already a valid IPv6 address
    if (inet_pton(AF_INET6, hostname.c_str(), &ipv6_addr) == 1)
    {
        ip_address = hostname;
        return ReturnCode::OK;
    }

    struct addrinfo hints;
    struct addrinfo *result;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC; // Allow both IPv4 and IPv6
    hints.ai_socktype = SOCK_RAW;

    int status = getaddrinfo(hostname.c_str(), NULL, &hints, &result);
    if (status != 0)
    {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(status));
        return ReturnCode::WrongArgument;
    }

    bool found = false;
    
    // Iterate through address results to find first valid IP
    for (struct addrinfo *p = result; p != NULL; p = p->ai_next)
    {
        // Handle IPv4 address
        if (p->ai_family == AF_INET)
        {
            struct sockaddr_in *ipv4 = (struct sockaddr_in *)p->ai_addr;
            char ip_str_buffer[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &(ipv4->sin_addr), ip_str_buffer, sizeof(ip_str_buffer));
            ip_address = ip_str_buffer;
            found = true;
            break;
        }
        // Handle IPv6 address
        else if (p->ai_family == AF_INET6)
        {
            struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)p->ai_addr;
            char ip_str_buffer[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &(ipv6->sin6_addr), ip_str_buffer, sizeof(ip_str_buffer));
            ip_address = ip_str_buffer;
            found = true;
            break;
        }
    }

    freeaddrinfo(result);

    if (!found)
    {
        fprintf(stderr, "Could not find a valid IPv4 or IPv6 address for %s\n", hostname.c_str());
        return ReturnCode::WrongArgument;
    }

    return ReturnCode::OK;
}

/**
 * @brief Parses command line arguments for server (-l) or client (-r, -s) mode
 */
void print_usage() {
    std::cerr << "Usage:" << std::endl;
    std::cerr << "  Server mode: ./secret -l [other arguments are ignored]" << std::endl;
    std::cerr << "  Client mode: ./secret -r <file> -s <host>" << std::endl;
}

int ParseArguments(int argc, char *argv[], bool &is_server, bool &is_verbose_mode, std::string &ip_address, std::string &file_path)
{
    if (argc < 2) {
        std::cerr << "Error: No arguments were provided." << std::endl;
        return ReturnCode::NoArguments;
    }

    std::vector<std::string> args(argv + 1, argv + argc);
    bool l_flag_present = false;

    // Parse all command line flags
    for (size_t i = 0; i < args.size(); ++i)
    {
        if (args[i] == "-l")
        {
            l_flag_present = true;
        }
        else if (args[i] == "-r")
        {
            // Read file path argument
            if (i + 1 < args.size()) {
                file_path = args[++i];
            } else {
                std::cerr << "Error: -r option requires a file path." << std::endl;
                return ReturnCode::WrongArgument;
            }
        }
        else if (args[i] == "-s")
        {
            // Resolve hostname
            if (i + 1 < args.size()) {
                if (ResolveHostName(args[++i], ip_address) != ReturnCode::OK) {
                    return ReturnCode::WrongArgument;
                }
            } else {
                std::cerr << "Error: -s option requires a hostname or IP address." << std::endl;
                return ReturnCode::WrongArgument;
            }
        }
        else if (args[i] == "-v")
        {
            is_verbose_mode = true;
        }
        else
        {
            std::cerr << "Unknown argument" << std::endl;
            return ReturnCode::WrongArgument;
        }
    }

    // Server mode selected 
    if (l_flag_present)
    {
        is_server = true;
        return ReturnCode::OK;
    }

    // Validate client mode has required arguments
    if (!file_path.empty() && !ip_address.empty())
    {
        is_server = false;
        return ReturnCode::OK;
    }

    std::cerr << "Error: Invalid argument combination." << std::endl;
    return ReturnCode::WrongArgument;
}

/**
 * @brief Generates 16 byte AES key by hashing input string with SHA256 and truncating
 */
std::vector<unsigned char> CreateEncryptHash(const std::string& input) {
  unsigned char hash[SHA256_DIGEST_LENGTH];
  unsigned int length_of_hash = 0;

  // Allocate hash context
  EVP_MD_CTX* context = EVP_MD_CTX_new();
  if (context == NULL) {
      throw std::runtime_error("Failed to create EVP_MD_CTX");
  }

  // Initialize SHA256 hashing
  if (EVP_DigestInit_ex(context, EVP_sha256(), NULL) != 1) {
      EVP_MD_CTX_free(context);
      throw std::runtime_error("EVP_DigestInit_ex failed");
  }

  // Add input string to hash computation
  if (EVP_DigestUpdate(context, input.c_str(), input.length()) != 1) {
      EVP_MD_CTX_free(context);
      throw std::runtime_error("EVP_DigestUpdate failed");
  }

  // Finalize hash computation
  if (EVP_DigestFinal_ex(context, hash, &length_of_hash) != 1) {
      EVP_MD_CTX_free(context);
      throw std::runtime_error("EVP_DigestFinal_ex failed");
  }

  EVP_MD_CTX_free(context);

  // Return first 16 bytes of 32-byte SHA256 hash for AES
  std::vector<unsigned char> truncated_hash(hash, hash + 16);
  return truncated_hash;
}

int main(int argc, char *argv[])
{
  bool is_server = false;
  std::string ip_address;
  std::string file_path;
  std::string server_filename;
  bool is_verbose_mode = false;

  int status = ParseArguments(argc, argv, is_server, is_verbose_mode, ip_address, file_path);

  if (status != ReturnCode::OK)
  {
    print_usage();
    return status;
  }

  // Generate AES encryption key from login string
  std::vector<unsigned char> hash = CreateEncryptHash(encryption_key);

  if (is_server)
  {
    try
    {
      Server server = Server(hash, is_verbose_mode);
      server.StartListen();
      return ReturnCode::OK;
    } 
    catch (const TransferError& e)
    {
        // Handle server errors not sent to client
        std::cerr << e.what() << std::endl;
        return e.code();
    }
  }
  else
  {
    Client client = Client(hash, ip_address, is_verbose_mode);
    try
    {
      client.ProcessFile(file_path);
      return ReturnCode::OK;
    }
    catch (const TransferError& e)
    {
        // Handle client errors with specific return codes
        std::cerr << e.what() << std::endl;
        return e.code();
    }
  }

  return ReturnCode::OK;
}