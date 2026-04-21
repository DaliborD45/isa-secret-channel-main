/**
 * @author Dalibor Detko xdetkod00
 * @name cipher.cpp
 */
#include "cipher.h"

Cipher::Cipher() : ctx(nullptr) {}

Cipher::~Cipher() {
    cleanup();
}

void Cipher::cleanup() {
    if (ctx) {
        // Free OpenSSL cipher context and reset pointer
        EVP_CIPHER_CTX_free(ctx);
        ctx = nullptr;
    }
}

bool Cipher::EncryptInit(const std::vector<unsigned char>& key, const std::array<unsigned char, 16>& iv) {
    cleanup(); 
    
    // Validate key is exactly 128 bits (16 bytes)
    if (key.size() != 16) {
        std::cerr << "Length of the key has to be 16 bytes" << key.size() << "\n";
        return false;
    }
    
    // Allocate new cipher context
    if (!(ctx = EVP_CIPHER_CTX_new())) {
        return false;
    }
    
    // Initialize AES-128-CBC encryption with key and IV
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, reinterpret_cast<const unsigned char*>(key.data()), iv.data())) {
        cleanup();
        return false;
    }
    return true;
}

bool Cipher::EncryptUpdate(const std::vector<unsigned char>& plaintext, std::vector<unsigned char>& ciphertext) {
    if (!ctx) return false;
    
    int len = 0;
    // Allocate buffer with extra space for padding
    ciphertext.resize(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    
    // Encrypt plaintext chunk (can be called multiple times)
    if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), plaintext.size())) {
        return false;
    }
    
    // Trim to actual encrypted size
    ciphertext.resize(len);
    return true;
}

bool Cipher::EncryptFinal(std::vector<unsigned char>& final_block) {
    if (!ctx) return false;
    
    int len = 0;
    final_block.resize(EVP_MAX_BLOCK_LENGTH);
    
    // Finalize encryption and apply padding
    if (1 != EVP_EncryptFinal_ex(ctx, final_block.data(), &len)) {
        cleanup();
        return false;
    }
    
    final_block.resize(len);
    cleanup();
    
    return true;
}

bool Cipher::DecryptInit(const std::vector<unsigned char>& key, const std::array<unsigned char, 16>& iv) {
    cleanup();
    
    // Validate key is exactly 128 bits (16 bytes)
    if (key.size() != 16) {
        return false;
    }
    
    // Allocate new cipher context
    if (!(ctx = EVP_CIPHER_CTX_new())) {
        return false;
    }
    
    // Initialize AES-128-CBC decryption with key and IV
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, reinterpret_cast<const unsigned char*>(key.data()), iv.data())) {
        cleanup();
        return false;
    }
    return true;
}

bool Cipher::DecryptUpdate(const std::vector<unsigned char>& ciphertext, std::vector<unsigned char>& plaintext) {
    if (!ctx) return false;
    
    int len = 0;
    plaintext.resize(ciphertext.size());
    
    // Decrypt ciphertext chunk (can be called multiple times)
    if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size())) {
        return false;
    }
    
    // Trim to actual decrypted size
    plaintext.resize(len);
    return true;
}

bool Cipher::DecryptFinal(std::vector<unsigned char>& final_block) {
    if (!ctx) return false;
    
    int len = 0;
    final_block.resize(EVP_MAX_BLOCK_LENGTH);
    
    // Finalize decryption and remove padding
    if (1 != EVP_DecryptFinal_ex(ctx, final_block.data(), &len)) {
        cleanup(); 
        return false;
    }
    
    final_block.resize(len);
    cleanup();
    return true;
}