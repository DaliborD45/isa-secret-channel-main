#include "filewriter.h"
#include <iostream>

// Konštruktor - zatiaľ nerobí nič špeciálne.
FileWriter::FileWriter() {}

// Deštruktor - zabezpečí, že akýkoľvek otvorený súbor sa pri zániku objektu zatvorí.
FileWriter::~FileWriter() {
    close();
}

void FileWriter::close() {
    if (file_stream.is_open()) {
        file_stream.close();
        std::cout << "[FileWriter] Súbor bol zatvorený.\n";
    }
}

bool FileWriter::open(const std::vector<unsigned char> filename) {
    // Najprv zatvoríme akýkoľvek predtým otvorený súbor.
    close();

    // Otvoríme nový súbor v binárnom režime.
    // ZMENA: std::ios::trunc zabezpečí, že ak súbor existuje, bude prepísaný.
    const std::string test_filename = "kokotina.txt";
    file_stream.open(test_filename, std::ios::binary | std::ios::trunc);

    if (!file_stream.is_open()) {
        std::cerr << "[FileWriter] Chyba: Nepodarilo sa otvoriť súbor '" << test_filename << "' pre zápis!\n";
        return false;
    }
    std::cout << "[FileWriter] Súbor '" << test_filename << "' je pripravený na zápis.\n";
    return true;
}

bool FileWriter::append(const unsigned char*data, uint16_t data_len) {
    // Skontrolujeme, či je nejaký súbor vôbec otvorený.
    if (!file_stream.is_open()) {
        std::cerr << "[FileWriter] Chyba: Žiadny súbor nie je otvorený pre zápis!\n";
        return false;
    }
    // std::cout.write(reinterpret_cast<const char*>(data), data_len);
    // std::cout << "\n" << std::endl;
    // Zapíšeme dáta.
    file_stream.write(reinterpret_cast<const char*>(data),data_len);

    // Kontrola, či zápis prebehol v poriadku.
    if (!file_stream) {
        std::cerr << "[FileWriter] Chyba pri zápise do súboru!\n";
        return false;
    }

    return true;
}

