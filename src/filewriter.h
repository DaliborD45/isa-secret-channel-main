/**
 * @author Dalibor Detko xdetkod00
 * @name filewriter.h
 */
#ifndef FILE_WRITER_H
#define FILE_WRITER_H

#include <string>
#include <fstream>
#include <vector>
#include <iostream>
#include <filesystem>

class FileWriter {
public:
    //Constructor
    FileWriter();
    //Destructor
    ~FileWriter();

    bool open(const std::vector<unsigned char> filename);

    bool append(const unsigned char* data,uint16_t data_len);

    void close();

private:
    std::ofstream file_stream; 
};

#endif // FILE_WRITER_H

