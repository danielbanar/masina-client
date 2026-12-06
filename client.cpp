#include <asm/ioctls.h>
#include <asm/termbits.h>
#include "config.h"
#include "utils.h"
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <regex>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

Config gConfig;

#define RADTODEG(radians) ((radians) * (180.0 / M_PI))
#define US_TO_CRSF(value) ((value - 1000) * (1792 - 191) / (2000 - 1000) + 191)
#define CRSF_CHANNELS 16
#define RC_MIN_GAP_US 2000
#define RC_KEEPALIVE_US 20000

int main()
{
    if (!gConfig.readConfig("/etc/masina.conf"))
        return 1;

    gConfig.print();

    int serialSocket = open(gConfig.serialPort.c_str(), O_RDWR);
    int baudrate = 420000;
    struct termios2 tio;
    ioctl(serialSocket, TCGETS2, &tio);
    tio.c_cflag &= ~CBAUD;
    tio.c_cflag |= BOTHER;
    tio.c_ispeed = baudrate;
    tio.c_ospeed = baudrate;
    tio.c_cc[VTIME] = 10;
    tio.c_cc[VMIN] = 64;

    tio.c_cflag = 7344;
    tio.c_iflag = 0;
    tio.c_oflag = 0;
    tio.c_lflag = 0;

    if (ioctl(serialSocket, TCSETS2, &tio) != 0)
        printf("serial error");

    // Set the serial port to non-blocking mode
    int flags = fcntl(serialSocket, F_GETFL, 0);
    if (flags == -1)
    {
        perror("Failed to get file status flags");
        close(serialSocket);
        return 1;
    }

    flags |= O_NONBLOCK;
    if (fcntl(serialSocket, F_SETFL, flags) == -1)
    {
        perror("Failed to set file status flags");
        close(serialSocket);
        return 1;
    }

    struct sockaddr_in groundAddr;
    int udpSocket = initializeSocket(gConfig.groundIP, 2223, groundAddr);
    uint8_t dummybuf[] = "INIT";
    sendto(udpSocket, dummybuf, 5, 0, (struct sockaddr*)&groundAddr, sizeof(groundAddr));
    Log(gConfig.debug, "Sent: Init");
    while (true)
    {
        static uint16_t crsfChannels[16] = {992, 992, 1716, 992, 191, 191, 191, 191, 997, 997, 997, 997, 0, 0, 1811, 1811};
        static bool fsMode = false;
        static auto lastValidPayload = std::chrono::steady_clock::now();
        static auto lastSentPayload = std::chrono::steady_clock::now();
        static bool freshChannels = false; // new set of RC channels

        // Sleep until the serial port or the UDP socket has data, or the next RC frame is due
        long long sinceSentUs = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - lastSentPayload).count();
        long long waitUs = (freshChannels ? RC_MIN_GAP_US : RC_KEEPALIVE_US) - sinceSentUs;
        struct pollfd fds[2] = {{serialSocket, POLLIN, 0}, {udpSocket, POLLIN, 0}};
        poll(fds, 2, waitUs > 0 ? (int)((waitUs + 999) / 1000) : 0);

        uint8_t serialBuffer[128] = {0};
        int serialReadBytes = read(serialSocket, &serialBuffer, sizeof(serialBuffer));
        try
        {
            if (serialReadBytes < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    char buf[64];
                    int n = snprintf(buf, sizeof(buf), "Serial read bytes: %d %d", serialReadBytes, errno);
                    Log(gConfig.debug, buf, n);
                }
                else
                {
                    Log(gConfig.debug, "Failed to read from serial port");
                    usleep(100000);
                }
            }
            else if (serialReadBytes == 0)
            {
                printf("EOF\n");
            }
            else
            {
                char buf[64];
                int n = snprintf(buf, sizeof(buf), "Serial read bytes: %d", serialReadBytes);
                Log(gConfig.debug, buf, n);
                sendto(udpSocket, serialBuffer, serialReadBytes, 0, (struct sockaddr*)&groundAddr, sizeof(groundAddr));
            }

            char udpBuffer[128];
            sockaddr_in clientAddr{};
            socklen_t addrLen = sizeof(clientAddr);
            ssize_t udpReadBytes = recvfrom(udpSocket, udpBuffer, sizeof(udpBuffer) - 1, 0, (struct sockaddr*)&clientAddr, &addrLen);
            if (udpReadBytes == -1)
            {
                if (errno == EWOULDBLOCK || errno == EAGAIN)
                {
                    auto currentTime = std::chrono::steady_clock::now();
                    auto elapsedTimeValid = std::chrono::duration_cast<std::chrono::milliseconds>(currentTime - lastValidPayload).count();
                    if (elapsedTimeValid >= gConfig.localTimeout)
                    {
                        // No data for 5m - Switch to local controller
                        if(setGpioCached(gConfig.elrsSwitchPin, false))
                            Log(gConfig.debug, "LOCAL TIMEOUT!");
                    }
                    else if (elapsedTimeValid >= gConfig.failsafeTimeout)
                    {
                        // No data for 5s - Failsafe
                        // std::cerr << "FAILSAFE_TIMEOUT\n";
                        crsfChannels[10] = fsMode ? US_TO_CRSF(1500) : US_TO_CRSF(2000);
                        char buf[64];
                        int n = snprintf(buf, sizeof(buf), "FS TIMEOUT! - %s", fsMode ? "LAND" : "GPS");
                        Log(gConfig.debug, buf, n);
                    }
                    else if (elapsedTimeValid >= gConfig.stabTimeout)
                    {
                        // No data for 250ms - STABILIZE
                        // std::cerr << "STABILIZE_TIMEOUT\n";
                        crsfChannels[0] = CRSF_CHANNEL_VALUE_MID;         // ROLL
                        crsfChannels[1] = CRSF_CHANNEL_VALUE_MID;         // PITCH
                        crsfChannels[2] = US_TO_CRSF(gConfig.hoverValue); // THROTTLE
                        crsfChannels[3] = CRSF_CHANNEL_VALUE_MID;         // YAW
                        crsfChannels[5] = CRSF_CHANNEL_VALUE_MIN;         // ANGLE MODE MODE
                        Log(gConfig.debug, "STAB TIMEOUT!");
                    }
                    auto elapsedTime = std::chrono::duration_cast<std::chrono::microseconds>(currentTime - lastSentPayload).count();
                    if ((freshChannels && elapsedTime >= RC_MIN_GAP_US) || elapsedTime >= RC_KEEPALIVE_US)
                    {
                        static uint8_t crsfPayload[26];
                        crsfPayload[0] = 0xC8;
                        crsfPayload[1] = 0x18;
                        crsfPayload[2] = 0x16;
                        crsfPayload[3] = (crsfChannels[0] & 0xFF);
                        crsfPayload[4] = ((crsfChannels[0] >> 8) & 0x07) | ((crsfChannels[1] & 0x1F) << 3);
                        crsfPayload[5] = ((crsfChannels[1] >> 5) & 0x3F) | ((crsfChannels[2] & 0x03) << 6);
                        crsfPayload[6] = ((crsfChannels[2] >> 2) & 0xFF);
                        crsfPayload[7] = ((crsfChannels[2] >> 10) & 0x01) | ((crsfChannels[3] & 0x7F) << 1);
                        crsfPayload[8] = ((crsfChannels[3] >> 7) & 0x0F) | ((crsfChannels[4] & 0x0F) << 4);
                        crsfPayload[9] = ((crsfChannels[4] >> 4) & 0x7F) | ((crsfChannels[5] & 0x01) << 7);
                        crsfPayload[10] = ((crsfChannels[5] >> 1) & 0xFF);
                        crsfPayload[11] = ((crsfChannels[5] >> 9) & 0x03) | ((crsfChannels[6] & 0x3F) << 2);
                        crsfPayload[12] = ((crsfChannels[6] >> 6) & 0x1F) | ((crsfChannels[7] & 0x07) << 5);
                        crsfPayload[13] = ((crsfChannels[7] >> 3) & 0xFF);
                        crsfPayload[14] = (crsfChannels[8] & 0xFF);
                        crsfPayload[15] = ((crsfChannels[8] >> 8) & 0x07) | ((crsfChannels[9] & 0x1F) << 3);
                        crsfPayload[16] = ((crsfChannels[9] >> 5) & 0x3F) | ((crsfChannels[10] & 0x03) << 6);
                        crsfPayload[17] = ((crsfChannels[10] >> 2) & 0xFF);
                        crsfPayload[18] = ((crsfChannels[10] >> 10) & 0x01) | ((crsfChannels[11] & 0x7F) << 1);
                        crsfPayload[19] = ((crsfChannels[11] >> 7) & 0x0F) | ((crsfChannels[12] & 0x0F) << 4);
                        crsfPayload[20] = ((crsfChannels[12] >> 4) & 0x7F) | ((crsfChannels[13] & 0x01) << 7);
                        crsfPayload[21] = ((crsfChannels[13] >> 1) & 0xFF);
                        crsfPayload[22] = ((crsfChannels[13] >> 9) & 0x03) | ((crsfChannels[14] & 0x3F) << 2);
                        crsfPayload[23] = ((crsfChannels[14] >> 6) & 0x1F) | ((crsfChannels[15] & 0x07) << 5);
                        crsfPayload[24] = ((crsfChannels[15] >> 3) & 0xFF);
                        crsfPayload[25] = CRC8(crsfPayload, 2, 0x18 - 1);
                        ssize_t serialWrittenBytes = write(serialSocket, crsfPayload, 26);
            
                        static auto lastMspPoll = currentTime;
                        if (gConfig.mspPollMs > 0 && serialWrittenBytes == 26 &&
                            std::chrono::duration_cast<std::chrono::milliseconds>(currentTime - lastMspPoll).count() >= gConfig.mspPollMs)
                        {
                            // sync, length, type 0x7A, to the FC (C8) from the radio (EA), MSPv1 start, size 1,
                            // MSP_WP, waypoint 255, MSPv1 XOR checksum (size ^ cmd ^ payload), CRC8 DVB-S2 of
                            // type..checksum. Older MSP-over-CRSF (the FC here) needs the XOR checksum: without it the
                            // reply was a CRC error (35 01 01 76); newer INAV ignores bytes past the size.
                            static const uint8_t mspWpRequest[11] = {0xC8, 0x09, 0x7A, 0xC8, 0xEA, 0x30, 0x01, 0x76, 0xFF, 0x88, 0x46};
                            if (write(serialSocket, mspWpRequest, sizeof(mspWpRequest)) == (ssize_t)sizeof(mspWpRequest))
                                Log(gConfig.debug, "Sent: MSP_WP #255");
                            lastMspPoll = currentTime;
                        }
                        /*static uint8_t linkPayload[15] = "\xC8\x0C\x14\x10\x17\x64\x05\x00\x01\x01\x00\x00\x00\x59"; //Dummy data
                        serialWrittenBytes = write(serialSocket, linkPayload, 14);*/
                        lastSentPayload = currentTime;
                        freshChannels = false;
                    }
                }
                else
                {
                    Log(gConfig.debug, "Error");
                    usleep(100000);
                }
            }
            else if (udpReadBytes == 0)
            {
                Log(gConfig.debug, "Connection closed by the server");
                usleep(100000);
            }
            else if (udpReadBytes > 0)
            {
                udpBuffer[udpReadBytes] = '\0';
                Log(gConfig.debug, udpBuffer, udpReadBytes);
                std::string strRegexpattern = "^CTL";
                for (size_t i = 0; i < gConfig.rcChannels + 3; i++) // Length + N + RC channels + CRC16
                    strRegexpattern += ",(-?\\d+)";
                strRegexpattern += "\r?\n?$";

                static std::regex regexPattern(strRegexpattern);
                std::cmatch matches;
                if (std::regex_search(udpBuffer, matches, regexPattern))
                {
                    size_t payloadLength = std::stol(matches[1]); // N + RC channels
                    if (payloadLength != gConfig.rcChannels + 1 || gConfig.rcChannels > CRSF_CHANNELS)
                        continue;
                    uint16_t payload[1 + CRSF_CHANNELS]; // N and the RC channels
                    payload[0] = std::stoi(matches[2]) & 0xFFFF;
                    for (int i = 1; i <= gConfig.rcChannels; i++) // Populate payload with rc channels
                        payload[i] = std::stoi(matches[i + 2]) & 0xFFFF;

                    uint16_t crcRecv = std::stoi(matches[matches.size() - 1]);
                    uint16_t crcCalc = CRC16(payload, payloadLength);
                    // printf("CRC16: recv=%d calc=%d\n", crcRecv, crcCalc);
                    if (crcRecv != crcCalc)
                    {
                        char buf[64];
                        int n = snprintf(buf, sizeof(buf), "CRC16 missmatch: recv=%d calc=%d", crcRecv, crcCalc);
                        Log(gConfig.debug, buf, n);
                        continue;
                    }

                    /*for (size_t i = 1; i < payloadLength; i++)
                    {
                        printf("CH%d %5d | ",i,payload[i]);
                    }
                    printf("\n");*/

                    // Valid payload
                    static unsigned long lastN = 0;
                    unsigned long N = std::stol(matches[2]);
                    if (lastN < N) // In order
                    {
                        lastN = N;
                        lastValidPayload = std::chrono::steady_clock::now();
                        for (size_t i = 0; i < payloadLength - 1; i++)
                            crsfChannels[i] = US_TO_CRSF(payload[i + 1]);
                        freshChannels = true;

                        // TODO: with RC_CHANNELS below 10
                        // This needs entire rework and not hard coded channels and values
                        fsMode = payload[10] == 2000;
                        setGpioCached(gConfig.elrsSwitchPin, payload[9] == 2000); // CH9 high: the FC listens to the ground
                    }
                    else
                    {
                        auto currentTime = std::chrono::steady_clock::now();
                        auto elapsedTime = std::chrono::duration_cast<std::chrono::seconds>(currentTime - lastValidPayload).count();
                        if (elapsedTime >= 2)
                            lastN = 0;
                    }
                }
                else
                {
                    std::cout << "Received on CRSF: " << udpBuffer;
                }
            }
        }
        catch (const std::exception& e)
        {
            std::cerr << "Exception: " << e.what() << std::endl;
            usleep(10000); // Sleep for 1 second on exception
        }
    }
    close(udpSocket);
    close(serialSocket);
    return 0;
}
