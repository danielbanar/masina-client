#include <cstdint>
#include <map>
#include <string>

struct Config
{
    uint32_t localTimeout = 300000;
    uint32_t failsafeTimeout = 5000;
    uint32_t stabTimeout = 250;
    int32_t elrsSwitchPin = 1; // ELRS_SWITCH_PIN, -1: none
    uint32_t hoverValue = 1200;
    std::string groundIP;
    uint32_t rcChannels = 12;
    std::string serialPort = "/dev/ttyS2";
    uint32_t debug = 0; // 0 = off, 1 = console, 2 = file
    uint32_t mspPollMs = 1000;

    bool readConfig(const std::string& filename);
    void print() const;
};