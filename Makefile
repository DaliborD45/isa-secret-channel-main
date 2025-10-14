# Makefile for Linux

CXX = g++
CXXFLAGS = -std=c++17 -Wall -Werror
LDFLAGS = -lssl -lcrypto

# Find all .cpp files in the src/ directory
SOURCES = $(wildcard src/*.cpp)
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
	sudo ./$(TARGET) -r ./testfilesmall.txt -s localhost  -l


client: 
	sudo ./$(TARGET) -r ./testfile.txt -s localhost 
	
clean:
	rm -f $(TARGET) $(OBJECTS)