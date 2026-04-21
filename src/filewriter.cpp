/**
 * @author Dalibor Detko xdetkod00
 * @name filewriter.cpp
 */
#include "filewriter.h"

FileWriter::FileWriter() {}

FileWriter::~FileWriter() {
    close();
}

void FileWriter::close() {
    if (file_stream.is_open()) {
        file_stream.close();
    }
}

bool FileWriter::open(const std::vector<unsigned char> filename) {
    // Close any previously opened file
    close();
    
    // Convert byte vector to string for filesystem path
    std::string filename_str(filename.begin(), filename.end());
    
    // Open in binary mode, truncating existing content
    file_stream.open(filename_str, std::ios::binary | std::ios::trunc);
    
    if (!file_stream.is_open()) {
        std::cerr << "Could not open " << filename_str << " for writing";
        return false;
    }
    return true;
}

bool FileWriter::append(const unsigned char* data, uint16_t data_len) {
    // Verify file stream is ready for writing
    if (!file_stream.is_open()) {
        std::cerr << "No file opened for writing";
        return false;
    }
    
    // Write binary data to file
    file_stream.write(reinterpret_cast<const char*>(data), data_len);
    
    // Check if write operation succeeded
    if (!file_stream) {
        std::cerr << "Error while writing to a file";
        return false;
    }
    return true;
}