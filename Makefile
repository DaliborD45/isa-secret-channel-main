# Makefile for Linux

CXX = g++
CXXFLAGS = -std=c++17 -Wall -Werror
LDFLAGS = -lssl -lcrypto

# Find all .cpp files in the src/ directory
SOURCES = src/cipher.cpp src/client.cpp src/errors.cpp src/filewriter.cpp src/secret.cpp src/server.cpp src/utils.cpp
OBJECTS = $(SOURCES:.cpp=.o)

TARGET = secret

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(OBJECTS) $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

run: all
	sudo ./$(TARGET) -r ./testfilesmall.txt -s localhost 

server: 
	sudo ./$(TARGET) -l


client: 
	sudo ./$(TARGET) -r ./testfile.txt -s 127.0.0.1
	
clean:
	rm -f $(TARGET) $(OBJECTS)