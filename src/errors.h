/**
 * @author Dalibor Detko xdetkod00
 * @name errors.h
 */
#ifndef ERROS_H
#define ERROS_H

#include <stdexcept>
#include <string>

// Enum to hold all possible error codes for clarity and type safety.
enum  ReturnCode {
    OK = 0,
    NoArguments = 2,
    WrongArgument = 3,
    WrongHostName = 4,
    WrongFilePath = 5,
    PacketNotSent = 6,
    CryptoError = 7,
    SocketError = 8, 
    CorruptedPacket = 9,
    RuntimeError = 10,
    WrongPacket = 11,
    UnknownError = 99
};

// All other exceptions in this application will inherit from this one.
class TransferError : public std::runtime_error {
public:
    // Constructor takes a message and an error code.
    TransferError(const std::string& message, ReturnCode code)
        : std::runtime_error(message), return_code(code) {}

    // Public method to get the specific error code associated with the exception.
    ReturnCode code() const noexcept {
        return return_code;
    }

private:
    ReturnCode return_code;
};

// Each class represents a specific category of error and is initialized
// with a corresponding default message and error code.
class ArgumentError : public TransferError {
public:
    explicit ArgumentError(const std::string& message, ReturnCode code = ReturnCode::WrongArgument)
        : TransferError(message, code) {}
};

//Created separate classes, in case of further modification
class ServerError : public TransferError{
public:
    explicit ServerError(const std::string& message, ReturnCode code)
        : TransferError(message, code) {}
};

class ClientError : public TransferError{
public:
    explicit ClientError(const std::string& message, ReturnCode code)
        : TransferError(message, code) {}  
};

#endif