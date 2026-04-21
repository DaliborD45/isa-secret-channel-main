/**
 * @author Dalibor Detko xdetkod00
 * @name utils.h
 */
#ifndef UTILS_H
#define UTILS_H

#include <vector>
#include <array>
#include <openssl/evp.h>
#include <string>
#include <iostream>
#include <iomanip> 



class Utils {
public:

    /**
     * @brief calculating checksum for packets using one's complement
     */
    static unsigned short CalculateChecksum(const void *data, int data_len);
};

#endif // UTILS_H
