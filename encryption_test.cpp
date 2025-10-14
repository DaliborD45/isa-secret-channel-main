#include <iostream>
#include <vector>
#include <string>
#include <array>
#include <openssl/rand.h>

// Skopírujte sem definíciu vašej triedy Encryptor
// alebo ju zahrňte cez #include "Encryptor.h"
#include "cipher.h"

// Pomocná funkcia na výpis
void print_data(const std::string& label, const std::vector<unsigned char>& data, bool as_string = false) {
    std::cout << label << " (" << data.size() << " bytes): ";
    if (as_string) {
        std::cout.write(reinterpret_cast<const char*>(data.data()), data.size());
    } else {
        for (unsigned char byte : data) {
            std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte) << " ";
        }
    }
    std::cout << std::dec << std::endl;
}


int main() {
    // --- Príprava ---
    std::string original_text = "Toto je dostatocne dlha testovacia sprava na overenie sifrovania.";
    std::vector<unsigned char> plaintext(original_text.begin(), original_text.end());

    // Pripravíme kľúč so SPRÁVNOU dĺžkou 16 bajtov
    std::string key_str = "0123456789abcdef"; // Presne 16 znakov/bajtov
    std::array<unsigned char, 16> iv;
    RAND_bytes(iv.data(), iv.size());

    std::cout << "--- Vstupné dáta ---\n";
    std::cout << "Dĺžka kľúča: " << key_str.size() << " bajtov (správne)\n";
    print_data("Pôvodný text", plaintext, true);

    // --- Šifrovanie ---
    std::vector<unsigned char> full_ciphertext;
    {
        Cipher encryptor;

        // 1. Inicializácia (iba raz!)
        bool init_ok = encryptor.EncryptInit(key_str, iv);
        if (!init_ok) {
            std::cerr << "❌ CHYBA: EncryptInit zlyhalo! Skontrolujte dĺžku kľúča a chybové hlášky OpenSSL.\n";
            return 1;
        }
        std::cout << "EncryptInit úspešné.\n";

        // 2. Aktualizácia (môže sa volať viackrát)
        std::vector<unsigned char> ciphertext_chunk;
        bool update_ok = encryptor.EncryptUpdate(plaintext, ciphertext_chunk);
        if (!update_ok) {
            std::cerr << "❌ CHYBA: EncryptUpdate zlyhalo!\n";
            return 1;
        }
        
        // KONTROLA: Aká je dĺžka?
        std::cout << "EncryptUpdate vyprodukovalo " << ciphertext_chunk.size() << " bajtov.\n";
        full_ciphertext.insert(full_ciphertext.end(), ciphertext_chunk.begin(), ciphertext_chunk.end());

        // 3. Finalizácia (iba raz na konci!)
        bool final_ok = encryptor.EncryptFinal();
        if (!final_ok) {
            std::cerr << "❌ CHYBA: EncryptFinal zlyhalo!\n";
            return 1;
        }
        std::cout << "EncryptFinal vyprodukovalo " << final_block.size() << " bajtov (padding).\n";
        full_ciphertext.insert(full_ciphertext.end(), final_block.begin(), final_block.end());
    }

    std::cout << "\n--- Výsledok ---\n";
    print_data("Finálny ciphertext", full_ciphertext);

    if (full_ciphertext.empty()) {
        std::cout << "\n❌ VÝSLEDOK: Ciphertext je prázdny! Problém pretrváva.\n";
    } else {
        std::cout << "\n✅ VÝSLEDOK: Ciphertext bol úspešne vygenerovaný.\n";
    }
    
    return 0;
}
