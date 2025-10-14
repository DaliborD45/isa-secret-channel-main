#ifndef FILE_WRITER_H
#define FILE_WRITER_H

#include <string>
#include <fstream>
#include <vector>

class FileWriter {
public:
    // Konštruktor a deštruktor
    FileWriter();
    ~FileWriter();

    // Metóda na otvorenie nového súboru pre zápis.
    // Ak už bol nejaký súbor otvorený, najprv ho bezpečne zatvorí.
    bool open(const std::vector<unsigned char> filename);

    // Metóda na zápis (pridanie) dát do aktuálne otvoreného súboru.
    bool append(const unsigned char* data,uint16_t data_len);

    // Metóda na explicitné zatvorenie súboru.
    void close();

private:
    // Privátna členská premenná - náš súborový stream.
    // Je to náš "globálny objekt" v rámci tejto atriedy.
    std::ofstream file_stream; 
};

#endif // FILE_WRITER_H

