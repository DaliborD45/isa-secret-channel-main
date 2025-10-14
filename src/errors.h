namespace ReturnCode
{
  enum STATUS
  {
    OK = 0,
    NoArguments = 5,
    WrongArgument = 6,
    WrongHostName = 7,
    WrongFilePath = 8,
    PacketNotSent = 9,
    EncryptionFailed = 10,
    SOCKET_ERROR = 11,
    CorruptedPacket = 12,
    OpenSSlError = 13

  };
}
