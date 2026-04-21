/**
 * @author Dalibor Detko xdetkod00
 * @name cipher.h
 */
#ifndef CIPHER_H
#define CIPHER_H

#include <vector>
#include <array>
#include <openssl/evp.h>
#include <stdexcept>
#include <openssl/err.h>
#include <iostream>
#include <string>

#include "errors.h"

class Cipher {
public:
    //Constructor
    Cipher();

    //Descructor
    ~Cipher();
    Cipher(const Cipher&) = delete;
    Cipher& operator=(const Cipher&) = delete;

   /**
     * @brief Initializes the encryption context with the provided key and IV.
     */
    bool EncryptInit(const std::vector<unsigned char>& key, const std::array<unsigned char, 16>& iv);
    
    /**
     * @brief Encrypts a chunk of plaintext and appends the result to the ciphertext vector.
     */
    bool EncryptUpdate(const std::vector<unsigned char>& plaintext, std::vector<unsigned char>& ciphertext);
    
    /**
     * @brief Finalizes the encryption process, handling any necessary padding.
     */
    bool EncryptFinal(std::vector<unsigned char>& final_block);

    /**
     * @brief Initializes the decryption context with the provided key and IV.
     */
    bool DecryptInit(const std::vector<unsigned char>& key, const std::array<unsigned char, 16>& iv);

    /**
     * @brief Decrypts a chunk of ciphertext and appends the result to the plaintext vector.
     */
    bool DecryptUpdate(const std::vector<unsigned char>& ciphertext, std::vector<unsigned char>& plaintext);

    /**
     * @brief Finalizes the decryption process, validating padding and outputting any remaining data.
     */
    bool DecryptFinal(std::vector<unsigned char>& final_block);

private:
    void cleanup();
    EVP_CIPHER_CTX* ctx;
};

#endif // CIPHER_H
