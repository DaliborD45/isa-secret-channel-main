#include <stdexcept>
#include <openssl/err.h>
#include <iostream>
#include <string>
#include "cipher.h"
#include "errors.h"

// Pomocná funkcia na výpis chýb OpenSSL
static void handle_openssl_errors() {
    std::cerr << "OpenSSL Error Stack:\n";
    ERR_print_errors_fp(stderr);
}

Cipher::Cipher() : m_ctx(nullptr) {}

Cipher::~Cipher() {
    cleanup();
}

void Cipher::cleanup() {
    if (m_ctx) {
        EVP_CIPHER_CTX_free(m_ctx);
        m_ctx = nullptr;
    }
}

// --- Šifrovanie ---

bool Cipher::EncryptInit(const std::string& key, const std::array<unsigned char, 16>& iv) {
    cleanup(); // Uistíme sa, že začíname s čistým kontextom
    
    // Pridali sme kontrolu dĺžky kľúča
    if (key.size() != 16) {
        std::cerr << "Chyba: Dĺžka kľúča pre AES-128 musí byť 16 bajtov. Poskytnutá dĺžka: " << key.size() << "\n";
        return false;
    }

    if (!(m_ctx = EVP_CIPHER_CTX_new())) {
        handle_openssl_errors();
        return false;
    }

    // Použijeme reinterpret_cast na konverziu z char* na unsigned char*
    if (1 != EVP_EncryptInit_ex(m_ctx, EVP_aes_128_cbc(), NULL, reinterpret_cast<const unsigned char*>(key.data()), iv.data())) {
        handle_openssl_errors();
        cleanup();
        return false;
    }
    return true;
}

bool Cipher::EncryptUpdate(const std::vector<unsigned char>& plaintext, std::vector<unsigned char>& ciphertext) {
    if (!m_ctx) return false;
    int len = 0;
    ciphertext.resize(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    if (1 != EVP_EncryptUpdate(m_ctx, ciphertext.data(), &len, plaintext.data(), plaintext.size())) {
        handle_openssl_errors();
        return false;
    }
    ciphertext.resize(len);
    return true;
}

bool Cipher::EncryptFinal(std::vector<unsigned char>& final_block) {
    // 1. Skontrolujeme, či je kontext platný. Ak nie, nemáme čo dokončovať.
    if (!m_ctx) return false;
    
    int len = 0;
    // 2. Pripravíme si buffer pre finálny blok. Bude mať maximálne 16 bajtov.
    final_block.resize(EVP_MAX_BLOCK_LENGTH);

    // 3. TOTO JE KĽÚČOVÉ VOLANIE:
    //    Povieme OpenSSL, aby dokončilo operáciu. Táto funkcia:
    //    a) Zoberie zvyšné dáta z interného buffera (ak nejaké sú).
    //    b) Aplikuje na ne štandardný PKCS#7 padding, aby vytvorila plný 16-bajtový blok.
    //    c) Zašifruje tento finálny, "padding" blok.
    //    d) Označí kontext ako neplatný pre ďalšie 'Update' operácie.
    if (1 != EVP_EncryptFinal_ex(m_ctx, final_block.data(), &len)) {
        handle_openssl_errors();
        cleanup(); // Upraceme aj pri chybe
        return false;
    }
    
    // 4. Zmenšíme buffer na reálnu veľkosť posledného bloku (môže byť 0 alebo 16).
    final_block.resize(len);

    // 5. Uvoľníme všetky zdroje spojené s kontextom.
    cleanup();
    
    return true;
}
// --- Dešifrovanie ---

bool Cipher::DecryptInit(const std::string& key, const std::array<unsigned char, 16>& iv) {
    cleanup();

    // Kontrola dĺžky kľúča
    if (key.size() != 16) {
        std::cerr << "Chyba: Dĺžka kľúča pre AES-128 musí byť 16 bajtov. Poskytnutá dĺžka: " << key.size() << "\n";
        return false;
    }

    if (!(m_ctx = EVP_CIPHER_CTX_new())) {
        handle_openssl_errors();
        return false;
    }
    
    // Použijeme reinterpret_cast na konverziu z char* na unsigned char*
    if (1 != EVP_DecryptInit_ex(m_ctx, EVP_aes_128_cbc(), NULL, reinterpret_cast<const unsigned char*>(key.data()), iv.data())) {
        handle_openssl_errors();
        cleanup();
        return false;
    }
    return true;
}

bool Cipher::DecryptUpdate(const std::vector<unsigned char>& ciphertext, std::vector<unsigned char>& plaintext) {
    if (!m_ctx) return false;
    int len = 0;
    plaintext.resize(ciphertext.size());
    if (1 != EVP_DecryptUpdate(m_ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size())) {
        handle_openssl_errors();
        return false;
    }
    plaintext.resize(len);
    return true;
}

bool Cipher::DecryptFinal(std::vector<unsigned char>& final_block) {
    // 1. Skontrolujeme, či je kontext platný.
    if (!m_ctx) return false;
    
    int len = 0;
    // 2. Pripravíme si buffer pre finálny dešifrovaný blok. 
    //    Bude mať maximálne 16 bajtov.
    final_block.resize(EVP_MAX_BLOCK_LENGTH);

    // 3. TOTO JE KĽÚČOVÉ VOLANIE:
    //    Povieme OpenSSL, aby dokončilo dešifrovanie. Táto funkcia:
    //    a) Zoberie posledný blok šifrovaného textu, ktorý zostal v internom bufferi.
    //    b) Dešifruje ho.
    //    c) OVERÍ PADDING: Pozrie sa na posledné bajty a skontroluje, či zodpovedajú
    //       štandardu PKCS#7. Ak nie (napr. dáta sú poškodené alebo kľúč/IV je nesprávny),
    //       táto funkcia ZLYHÁ a vráti chybu.
    //    d) ODSTRÁNI PADDING: Ak je padding v poriadku, odstráni ho.
    if (1 != EVP_DecryptFinal_ex(m_ctx, final_block.data(), &len)) {
        std::cerr << "Decryption failed: Could be incorrect key, IV, or corrupted data (bad padding).\n";
        handle_openssl_errors();
        cleanup(); // Upraceme aj pri chybe
        return false;
    }
    
    // 4. Zmenšíme buffer na reálnu veľkosť finálnych dát (bez paddingu).
    //    'len' teraz obsahuje počet reálnych bajtov v poslednom bloku.
    final_block.resize(len);

    // 5. Uvoľníme všetky zdroje spojené s kontextom.
    cleanup();
    
    return true;
}

// int Client::EncryptMessage(
//     unsigned char *plaintext, int plaintext_len,
//     unsigned char *key,
//     int key_len,
//     unsigned char *iv,
//     unsigned char *ciphertext)
//   {
//     //TODO: musime vytvorit aby kluc doplan do 16 bitov
//     EVP_CIPHER_CTX *ctx;  
//     int len = 0;
//     int ciphertext_len = 0;
  
//     // Kontrola dĺžky kľúča. Pre AES-128 to musí byť presne 16 bajtov.
//     if (key_len != 16)
//     {
//         // perror() nie je vhodný na aplikačné chyby, použijeme std::cerr
//         std::cerr << "Chyba: Dĺžka kľúča musí byť 16 bajtov pre AES-128. Poskytnutá dĺžka: " << key_len << std::endl;
//         return ReturnCode::EncryptionFailed;
//     }
  
//     // Vytvorenie a inicializácia kontextu
//     if(!(ctx = EVP_CIPHER_CTX_new())) {
//         return ReturnCode::EncryptionFailed;
//     }
    
//     // Inicializácia šifrovania. 
//     // TOTO JE JEDINÁ ZMENA: Použijeme EVP_aes_128_cbc() namiesto 256.
//     if(1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv)) {
//         EVP_CIPHER_CTX_free(ctx);
//         return ReturnCode::EncryptionFailed;
//     }
  
//     // Poskytnutie dát na zašifrovanie.
//     if (1 != EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len)) {
//         EVP_CIPHER_CTX_free(ctx);
//         return ReturnCode::EncryptionFailed;
//     }
//     ciphertext_len = len;
  
//     // Dokončenie šifrovania (pridanie paddingu).
//     if(1 != EVP_EncryptFinal_ex(ctx, ciphertext + len, &len)) {
//         EVP_CIPHER_CTX_free(ctx);
//         return ReturnCode::EncryptionFailed;
//     }
//     ciphertext_len += len;
  
//     // Upratanie
//     EVP_CIPHER_CTX_free(ctx);
  
//     return ciphertext_len;
//   }


// int Server::DecryptMessage(const unsigned char *ciphertext, int ciphertext_len, const unsigned char *key,
//     const unsigned char *iv,
//     unsigned char *plaintext)
//   {
//     EVP_CIPHER_CTX *ctx = nullptr;
//     int len = 0;
//     int plaintext_len = 0;
  
//     // 1. Vytvorenie a inicializácia kontextu
//     if (!(ctx = EVP_CIPHER_CTX_new())) {
//     // Vyhodíme výnimku namiesto vrátenia chybového kódu
//     throw std::runtime_error("EVP_CIPHER_CTX_new() failed.");
//     }
  
//     // 2. Inicializácia dešifrovania s rovnakou šifrou, kľúčom a IV
//     if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv)) {
//     EVP_CIPHER_CTX_free(ctx);
//     throw std::runtime_error("EVP_DecryptInit_ex() failed.");
//     }
  
//     // 3. Dešifrovanie hlavnej časti dát
//     if (1 != EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len)) {
//     EVP_CIPHER_CTX_free(ctx);
//     throw std::runtime_error("EVP_DecryptUpdate() failed.");
//     }
//     plaintext_len = len;
  
//     // 4. Dešifrovanie posledného bloku a overenie paddingu.
//     if (1 != EVP_DecryptFinal_ex(ctx, plaintext + len, &len)) {
//     EVP_CIPHER_CTX_free(ctx);
//     // Vyhodíme výnimku s detailným popisom
//     throw std::runtime_error("Decryption failed: Could be incorrect key, IV, or corrupted data (bad padding).");
//     }
//     plaintext_len += len;
  
//     // 5. Upratanie
//     EVP_CIPHER_CTX_free(ctx);
  
//     // 6. ZMENA: Vraciame reálnu dĺžku dešifrovaných dát
//     return plaintext_len;
//   };