#ifndef CIPHER_H
#define CIPHER_H

#include <vector>
#include <array>
#include <openssl/evp.h>
#include <string>

class Cipher {
public:
    Cipher();
    ~Cipher();

    // Zakážeme kopírovanie, keďže trieda spravuje zdroj (kontext)
    Cipher(const Cipher&) = delete;
    Cipher& operator=(const Cipher&) = delete;

    // --- Metódy pre šifrovanie ---
    bool EncryptInit(const std::string& key, const std::array<unsigned char, 16>& iv);
    bool EncryptUpdate(const std::vector<unsigned char>& plaintext, std::vector<unsigned char>& ciphertext);
    bool EncryptFinal(std::vector<unsigned char>& final_block);

    // --- Metódy pre dešifrovanie ---
    bool DecryptInit(const std::string& key, const std::array<unsigned char, 16>& iv);
    bool DecryptUpdate(const std::vector<unsigned char>& ciphertext, std::vector<unsigned char>& plaintext);
    bool DecryptFinal(std::vector<unsigned char>& final_block);

private:
    // Privátna metóda na bezpečné upratanie kontextu
    void cleanup();

    // Privátna členská premenná - náš šifrovací/dešifrovací "motor"
    EVP_CIPHER_CTX* m_ctx;
};

#endif // CIPHER_H
