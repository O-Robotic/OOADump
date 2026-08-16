//Copyright (C) 2026 O-Robotic

//This program is free software: you can redistribute it and/or modify
//it under the terms of the GNU General Public License as published by
//the Free Software Foundation, either version 3 of the License, or
//(at your option) any later version.

//This program is distributed in the hope that it will be useful,
//but WITHOUT ANY WARRANTY; without even the implied warranty of
//MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//GNU General Public License for more details.

//You should have received a copy of the GNU General Public License
//along with this program.  If not, see <https://www.gnu.org/licenses/>.

#define _CRT_SECURE_NO_WARNINGS
#include <iostream>
#include <string>
#include <cstdint>
#include <algorithm>
#include <format>
#include <filesystem>
#include <fstream>
#include <memory>
#include <assert.h>
#include <array>
#include <wchar.h>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <inttypes.h>
#include <uchar.h>
#include "win_def.h"
#include <mbedtls/base64.h>
#include <psa/crypto.h>

static const char* GetKeyFromEnvVar()
{
    return std::getenv("OOA_UNPACK_KEY");
}

#ifndef ARRAYSIZE
#define ARRAYSIZE(A) (sizeof(A) / sizeof(*A))
#endif

constexpr psa_algorithm_t g_OOADataCipher = PSA_ALG_CBC_NO_PADDING;
constexpr psa_algorithm_t g_EALicenseCipher = PSA_ALG_CBC_NO_PADDING;

static const uint8_t s_DLFDecryptionKey[] = {
        0x41, 0x32, 0x72, 0x2D, 0xD0, 0x82, 0xEF, 0xB0, 
        0xDC, 0x64, 0x57, 0xC5, 0x76, 0x68, 0xCA, 0x09
};

static constexpr size_t s_LicenseDataOffset = 0x41;

static std::unique_ptr<unsigned char[]> Base64Decode(const char* const pszInput, size_t* const len)
{
    size_t bytesNeeded = 0;
    int ret = mbedtls_base64_decode(NULL, 0, &bytesNeeded, reinterpret_cast<const unsigned char*>(pszInput), *len);

    if (ret != MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL && ret != 0)
        return nullptr;

    std::unique_ptr<unsigned char[]> bytes = std::unique_ptr<unsigned char[]>(new unsigned char[bytesNeeded]);
    
    ret = mbedtls_base64_decode(bytes.get(), bytesNeeded, len, reinterpret_cast<const unsigned char*>(pszInput), *len);
    if (ret != 0)
    {
        return nullptr;
    }

    return bytes;
}

static bool LoadExeKey(std::string& keyBase64, const uint32_t iGameID, const std::filesystem::path& licensesPath)
{
    std::unique_ptr<char[]> pLicenseData = {};
    const char* pszLicenseXML = nullptr;

    const std::wstring str = std::format(L"{}.dlf", iGameID);
    const std::filesystem::path licensePath = licensesPath / str;

    if (!std::filesystem::exists(licensePath))
        return false;

    size_t nLicenseFileSize = std::filesystem::file_size(licensePath);
    size_t nLicenseBufferSize = 0;
    if (nLicenseFileSize < s_LicenseDataOffset)
        return false;

    {
        std::ifstream licenseFile(licensePath, std::ios::binary);
        if (!licenseFile || !licenseFile.good())
            return false;

        nLicenseBufferSize = nLicenseFileSize + 1;

        pLicenseData = std::unique_ptr<char[]>(new char[nLicenseBufferSize]); //Extra byte so we can null terminate it to read it like a string
        licenseFile.read(pLicenseData.get(), nLicenseFileSize);
        nLicenseFileSize = licenseFile.gcount();
    }
    
    const size_t nLicenseDataSize = nLicenseFileSize - s_LicenseDataOffset;   
    size_t nLicensePlainTextLen = 0;

    {
        uint8_t iv[16] = {};

        psa_key_attributes_t keyAttributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_set_key_type(&keyAttributes, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&keyAttributes, sizeof(s_DLFDecryptionKey) * 8);
        psa_set_key_usage_flags(&keyAttributes, PSA_KEY_USAGE_DECRYPT);
        psa_set_key_algorithm(&keyAttributes, g_OOADataCipher);

        psa_key_id_t key;
        psa_status_t status = psa_import_key(&keyAttributes, s_DLFDecryptionKey, sizeof(s_DLFDecryptionKey), &key);
        if (status != PSA_SUCCESS)
        {
            printf("Failed to import decryption key\n");
            psa_destroy_key(key);
            return false;
        }

        psa_reset_key_attributes(&keyAttributes);

        psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
        status = psa_cipher_decrypt_setup(&operation, key, g_OOADataCipher);
        if (status != PSA_SUCCESS)
        {
            printf("Failed to setup decryption context\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        status = psa_cipher_set_iv(&operation, iv, sizeof(iv));
        if (status != PSA_SUCCESS)
        {
            printf("Failed to set iv\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        size_t olen = 0;

        if (psa_cipher_update(&operation, reinterpret_cast<unsigned char*>(&pLicenseData[s_LicenseDataOffset]),
            nLicenseDataSize, reinterpret_cast<unsigned char*>(&pLicenseData[s_LicenseDataOffset]), nLicenseDataSize, &olen) != PSA_SUCCESS)
        {
            printf("Failed to perform DLF decryption, corrupt file?\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        nLicensePlainTextLen = olen;

        if (psa_cipher_finish(&operation, reinterpret_cast<unsigned char*>(&pLicenseData[s_LicenseDataOffset + olen]), 
            nLicenseDataSize - olen, &olen) != PSA_SUCCESS)
        {
            printf("Failed to perform DLF decryption, corrupt file?\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        nLicensePlainTextLen += olen;

        assert(nLicensePlainTextLen < nLicenseBufferSize);
        pLicenseData[nLicensePlainTextLen] = '\0';
        
        pszLicenseXML = reinterpret_cast<const char*>(&pLicenseData[s_LicenseDataOffset]);

        psa_cipher_abort(&operation);
        psa_destroy_key(key);
    }

    printf("DLF Decrypt Success\n");

    //Parse out the cipher key
    const char* pszCipherKeyStart = strstr(pszLicenseXML, "<CipherKey>");
    
    if (!pszCipherKeyStart)
    {
        printf("Could not find license cipher key start\n");
        return false;
    }

    constexpr size_t CipherKeyStartOffset = sizeof("<CipherKey>") - 1;
    pszCipherKeyStart += CipherKeyStartOffset;

    const char* const pszCipherKeyEnd = strstr(pszCipherKeyStart, "</CipherKey>");

    keyBase64 = std::string(pszCipherKeyStart, pszCipherKeyEnd - pszCipherKeyStart);
    return true;
}

struct OOAImportInfo_t
{
    DWORD m_gapUnkDword00;
    char m_gap00[8];
    DWORD m_ImportNameOffset;
    DWORD m_gapUnkDword010;
};

struct OOAEncryptedChunkHeader_t
{
    DWORD m_RVA;
    DWORD m_RealSize;
    DWORD m_BlockSize;
    char m_gap00C[4];
    uint32_t m_CRCa;
    char m_gap00[4];
    uint32_t m_CRCb;
    char m_gap001C[4];
    char m_ChecksumData[16];
};

static_assert(sizeof(OOAEncryptedChunkHeader_t) == 48);

#pragma pack(1)
struct OOAHeader_t
{
    uint32_t GetContentID() const {
        char buff[8];
        static_assert(sizeof(buff) / sizeof(*buff) == sizeof(m_wszContentID) / sizeof(*m_wszContentID));
        
        size_t i = 0;
        for(; m_wszContentID[i] != 0 && i < sizeof(buff) - 1; i++) {
            buff[i] = (char)m_wszContentID[i];
        }

        buff[i] = '\0';
        return (uint32_t)strtoul(buff, nullptr, 10);
    }

    char m_gap008[16];
    char m_szUnpackerModule[22]; // Not sure about the size on this one, i would assume it varies by version maybe
    uint32_t m_OOAVersionMagic; // 'OOA5'
    char m_gap030[18];
    BYTE gap4C[6];
    char16_t m_wszContentID[8];
    char m_gap044[656];
    DWORD m_unkDWORD2E2;
    uint32_t m_unkDWORD02E6;
    uint32_t m_unkDWORD02EA;
    char m_gap2EE[236];

    //Some related stuff im not sure of, maybe used for a different game
    uint32_t m_unkDWORD03DA;
    uint32_t m_unkDWORD03DE;
    uint64_t m_unkDWORD03E2;
    
    uint32_t m_OriginalEntryPointRVA;
    
    //Is this the correct size, idk i couldnt find anything else using the range this took up so maybe
    uint8_t m_nEncryptedChunks;
    OOAEncryptedChunkHeader_t m_EncryptedChunkHeaders[10]; 
    
    char m_gap05CF[8];
    char m_unkBYTE05D7;

    uint64_t m_ImageBaseAddress;
    uint32_t m_ExpectedImageSize;
    IMAGE_DATA_DIRECTORY m_ImportDirectory;
    IMAGE_DATA_DIRECTORY m_RelocDirectory;
    IMAGE_DATA_DIRECTORY m_IATDirectory;
    
    char m_szSomeModuleName[16];
    bool m_bUnk;
    char m_gap0060D[5];
};

static_assert(sizeof(OOAHeader_t) == 1554);

static const IMAGE_SECTION_HEADER* FindSectionForRVA(const IMAGE_NT_HEADERS* const pNTHeaders, DWORD RVA)
{
    const IMAGE_SECTION_HEADER* pSection = IMAGE_FIRST_SECTION(pNTHeaders);
    for (size_t i = 0; i < pNTHeaders->FileHeader.NumberOfSections; i++, pSection++)
    {
        const DWORD sectionStart = pSection->VirtualAddress;
        const DWORD sectionEnd = pSection->VirtualAddress + pSection->Misc.VirtualSize;
        if (RVA >= sectionEnd || RVA < sectionStart)
            continue;

        return pSection;
    }

    return 0;
}

static const IMAGE_SECTION_HEADER* FindSectionByName(const IMAGE_NT_HEADERS* const pNTHeaders, const char* const pszString)
{
    const IMAGE_SECTION_HEADER* pSection = IMAGE_FIRST_SECTION(pNTHeaders);
    for (size_t i = 0; i < pNTHeaders->FileHeader.NumberOfSections; i++, pSection++)
    {
        if (strcmp((const char*)pSection->Name, pszString) == 0)
            return pSection;
    }

    return nullptr;
}

static const IMAGE_SECTION_HEADER* FindEndSegment(const IMAGE_NT_HEADERS* const pNTHeaders)
{
    const IMAGE_SECTION_HEADER* pSection = IMAGE_FIRST_SECTION(pNTHeaders);
    const IMAGE_SECTION_HEADER* pLastSection = pSection;

    for (size_t i = 0; i < pNTHeaders->FileHeader.NumberOfSections; i++, pSection++)
    {
        if (pSection->PointerToRawData > pLastSection->PointerToRawData)
            pLastSection = pSection;
    }

    return pLastSection;
}

static DWORD GetImageRawSize(const IMAGE_NT_HEADERS* const pNTHeaders)
{
    const IMAGE_SECTION_HEADER* const pEndSegment = FindEndSegment(pNTHeaders);
    return pEndSegment->PointerToRawData + pEndSegment->SizeOfRawData;
}

static void RemoveSectionDefinition(IMAGE_NT_HEADERS* pNTHeaders, const IMAGE_SECTION_HEADER* const pSectionHeader)
{
    IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(pNTHeaders);
    const size_t iSectionHeader = (char*)pSectionHeader - (char*)sections;

    for (WORD i = (WORD)iSectionHeader; i < pNTHeaders->FileHeader.NumberOfSections - 1; i++)
        sections[i] = sections[i + 1];
}

static void UpdateImageSize(IMAGE_NT_HEADERS* const pNTHeaders)
{
    WORD numSections = pNTHeaders->FileHeader.NumberOfSections;
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(pNTHeaders);
    const DWORD sectionAlign = pNTHeaders->OptionalHeader.SectionAlignment;

    DWORD sizeOfImage = 0;

    for (WORD i = 0; i < numSections; i++)
    {
        const DWORD sectionEnd = sections[i].VirtualAddress +
            (sections[i].Misc.VirtualSize != 0
                ? sections[i].Misc.VirtualSize
                : sections[i].SizeOfRawData);

        const DWORD aligned = (sectionEnd + sectionAlign - 1) & ~(sectionAlign - 1);

        if (aligned > sizeOfImage)
            sizeOfImage = aligned;
    }

    const DWORD headersAligned = (pNTHeaders->OptionalHeader.SizeOfHeaders + sectionAlign - 1)
        & ~(sectionAlign - 1);

    pNTHeaders->OptionalHeader.SizeOfImage = std::max(sizeOfImage, headersAligned);
}

struct OOAUnpackCtx_s
{
    std::unique_ptr<unsigned char[]> m_pFileBuffer;
    size_t m_nFileBufferSize;

    std::unique_ptr<unsigned char[]> m_pContentKey;
    size_t m_nContentKeyLength;

    OOAHeader_t* m_pOOAHeader;
    IMAGE_NT_HEADERS* m_pImageHeaders;
    const IMAGE_SECTION_HEADER* m_pOOASection;
};

bool DecryptDataChunksInPlace(const OOAUnpackCtx_s& unpackContext)
{
    //Get rid of build error on non debug builds
    const OOAHeader_t* pOOAHeader = unpackContext.m_pOOAHeader;
    const IMAGE_NT_HEADERS* pNTHeaders = unpackContext.m_pImageHeaders;

    uint8_t iv[16] = {};

    psa_key_attributes_t keyAttributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&keyAttributes, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&keyAttributes, g_OOADataCipher);
    psa_set_key_type(&keyAttributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&keyAttributes, unpackContext.m_nContentKeyLength * 8);

    psa_key_id_t key;
    psa_status_t status = psa_import_key(&keyAttributes, unpackContext.m_pContentKey.get(), unpackContext.m_nContentKeyLength, &key);
    if (status != PSA_SUCCESS)
    {
        printf("Failed to import decryption key\n");
        psa_destroy_key(key);
        return false;
    }

    psa_reset_key_attributes(&keyAttributes);

    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;

    //Decrypt all the data in the Chunks
    for (uint8_t iChunk = 0; iChunk < pOOAHeader->m_nEncryptedChunks; iChunk++)
    {
        const OOAEncryptedChunkHeader_t& ChunkHeader = pOOAHeader->m_EncryptedChunkHeaders[iChunk];

        if (!ChunkHeader.m_RVA || !ChunkHeader.m_RealSize)
            continue;

        printf("Decrypting chunk at RVA 0x%010" PRIX32 "\n", ChunkHeader.m_RVA);

        const IMAGE_SECTION_HEADER* const pSectionHeader = FindSectionForRVA(pNTHeaders, ChunkHeader.m_RVA);

        if (!pSectionHeader)
            return false;

        unsigned char* const pChunkData = unpackContext.m_pFileBuffer.get() + pSectionHeader->PointerToRawData;
        operation = PSA_CIPHER_OPERATION_INIT;

        status = psa_cipher_decrypt_setup(&operation, key, g_OOADataCipher);
        if (status != PSA_SUCCESS)
        {
            printf("Failed to setup decryption context\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        status = psa_cipher_set_iv(&operation, iv, sizeof(iv));
        if (status != PSA_SUCCESS)
        {
            printf("Failed to set iv\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        size_t olen = 0;
        status = psa_cipher_update(&operation, pChunkData, ChunkHeader.m_RealSize, pChunkData, ChunkHeader.m_RealSize, &olen);
        if (status != PSA_SUCCESS)
        {
            printf("Failed to update cipher with data\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        status = psa_cipher_finish(&operation, &pChunkData[olen], ChunkHeader.m_RealSize - olen, &olen);
        if (status != PSA_SUCCESS)
        {
            printf("Failed to finish decryption\n");
            psa_cipher_abort(&operation);
            psa_destroy_key(key);
            return false;
        }

        printf("Decrypted %" PRIu32 " bytes\n", ChunkHeader.m_RealSize);
        psa_cipher_abort(&operation);
    }

    printf("Decryped game content\n");
    psa_cipher_abort(&operation);
    psa_destroy_key(key);

    return true;
}

static bool UnpackExe(const OOAUnpackCtx_s& unpackContext, const std::filesystem::path& unpackedFilePath)
{
    if(!DecryptDataChunksInPlace(unpackContext))
    {
        printf("File Decryption Failed\n");
        return false;
    }

    IMAGE_NT_HEADERS* pNTHeaders = unpackContext.m_pImageHeaders;
    OOAHeader_t* pOOAHeader = unpackContext.m_pOOAHeader;

    pNTHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = pOOAHeader->m_ImportDirectory;
    pNTHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = pOOAHeader->m_RelocDirectory;
    pNTHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT] = pOOAHeader->m_IATDirectory;

    pNTHeaders->OptionalHeader.AddressOfEntryPoint = pOOAHeader->m_OriginalEntryPointRVA;

    //Remove the signature definition from the file as it will no longer be valid
    pNTHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY] = {};

    //Attempt to remove the OOA segment since we will not need it anymore
    const IMAGE_SECTION_HEADER* pEndSection = FindEndSegment(pNTHeaders);

    //OOA section is at the end of the file, we can remove it
    if (pEndSection == unpackContext.m_pOOASection)
    {
        printf(".ooa section removed\n");
        pNTHeaders->FileHeader.NumberOfSections--;
        RemoveSectionDefinition(pNTHeaders, unpackContext.m_pOOASection);
        UpdateImageSize(pNTHeaders);

        if (pNTHeaders->OptionalHeader.SizeOfImage != pOOAHeader->m_ExpectedImageSize)
        {
            printf("Invalid image created, expected image size 0x%08" PRIX32 ", exctracted image size was 0x%08" PRIX32 "\n",
                pOOAHeader->m_ExpectedImageSize, pNTHeaders->OptionalHeader.SizeOfImage);

            return false;
        }
    }
    else //OOA segment cant be cleanly removed
    {
        UpdateImageSize(pNTHeaders);
        const DWORD nRealCurrentImageSize = pNTHeaders->OptionalHeader.SizeOfImage - unpackContext.m_pOOASection->Misc.VirtualSize;
        if (nRealCurrentImageSize != pOOAHeader->m_ExpectedImageSize)
        {
            printf("Invalid image created, expected image size 0x%08" PRIX32 ", exctracted image size was 0x%08x\n",
                pOOAHeader->m_ExpectedImageSize, nRealCurrentImageSize);

            return false;
        }
        printf("Cannot cleanly remove .ooa header section\n");
    }

    const DWORD nNewFileLength = GetImageRawSize(pNTHeaders);

    pNTHeaders->OptionalHeader.CheckSum = 0;
    pNTHeaders->OptionalHeader.CheckSum = CalcPEChecksum(unpackContext.m_pFileBuffer.get(), nNewFileLength);

    std::filesystem::path outputPath = unpackedFilePath;
    std::ofstream outputFile(outputPath, std::ios::binary | std::ios::trunc | std::ios::out);

    if (!outputFile || !outputFile.good())
        return false;

    outputFile.write(reinterpret_cast<const char*>(unpackContext.m_pFileBuffer.get()), nNewFileLength);
    return true;
}

bool LoadPackedExe(OOAUnpackCtx_s& unpackContext, const std::filesystem::path executablePath)
{
    if (!executablePath.has_filename() || !std::filesystem::exists(executablePath))
        return false;

    std::unique_ptr<unsigned char[]> pExecutableBuffer;
    size_t nExecutableFileSize = 0;

    {
        nExecutableFileSize = std::filesystem::file_size(executablePath);
        if (!nExecutableFileSize)
            return false;

        std::ifstream inputFileStream(executablePath, std::ios::binary);
        if (!inputFileStream || !inputFileStream.good())
            return false;

        pExecutableBuffer = std::unique_ptr<unsigned char[]>(new unsigned char[nExecutableFileSize]);
        inputFileStream.read(reinterpret_cast<char*>(pExecutableBuffer.get()), nExecutableFileSize);
        nExecutableFileSize = inputFileStream.gcount();
    }

    const IMAGE_DOS_HEADER* const pImageDosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(pExecutableBuffer.get());
    IMAGE_NT_HEADERS* const pNTHeaders = reinterpret_cast<IMAGE_NT_HEADERS*>(pExecutableBuffer.get() + pImageDosHeader->e_lfanew);
    const IMAGE_SECTION_HEADER* const pOOASectionHeader = FindSectionByName(pNTHeaders, ".ooa");

    if (!pOOASectionHeader)
        return false;

    printf("Found OOA Section\n");

    //Bad header size
    if (pOOASectionHeader->Misc.VirtualSize < 1554)
        return false;

    unpackContext.m_pOOAHeader = reinterpret_cast<OOAHeader_t*>(pExecutableBuffer.get() + pOOASectionHeader->PointerToRawData);
    unpackContext.m_pImageHeaders = pNTHeaders;
    unpackContext.m_pFileBuffer = std::move(pExecutableBuffer);
    unpackContext.m_nFileBufferSize = nExecutableFileSize;
    unpackContext.m_pOOASection = pOOASectionHeader;
    return true;
}

static bool SetKeyFromBase64(OOAUnpackCtx_s& unpackContext, const char* const pszKey, size_t nKeyLength)
{
    size_t nLength = nKeyLength;
    std::unique_ptr<unsigned char[]> pKeyBytes = Base64Decode(pszKey, &nLength);
    if (!pKeyBytes)
    {
        printf("Failed to decode license base64 key\n");
        return false;
    }

    unpackContext.m_pContentKey = std::move(pKeyBytes);
    unpackContext.m_nContentKeyLength = nLength;
    return true;
}

static bool LoadLicenseData(OOAUnpackCtx_s& unpackContext, const std::filesystem::path& licenseDirectory)
{
    const uint32_t ContentID = unpackContext.m_pOOAHeader->GetContentID();

    printf("Application Content ID %" PRIu32 "\n", ContentID);

    std::string keyBase64;
    if (!LoadExeKey(keyBase64, ContentID, licenseDirectory))
    {
        printf("Failed to load license for content id %" PRIu32 "\n", ContentID);
        return false;
    }

    return SetKeyFromBase64(unpackContext, keyBase64.c_str(), keyBase64.size());
}

static bool LoadKeyFromEnvVar(OOAUnpackCtx_s& unpackCtx)
{
    const char* const pszKey = GetKeyFromEnvVar();

    if (!pszKey)
        return false;

    const size_t nKeyLength = strlen(pszKey);
    return SetKeyFromBase64(unpackCtx, pszKey, nKeyLength);
}

struct OOADumpOptions_t
{
    std::string m_LicenseDir;
    std::string m_OutputFile;
    std::string m_ExePath;
};

bool ParseCommandLineOptions(int argc, char** argv, OOADumpOptions_t& options)
{
    for (int i = 1; i < argc; i++)
    {
        const char* const pszArg = argv[i];

        if (strcmp(pszArg, "--licensedir") == 0)
        {
            if (i + 1 >= argc)
                return false;

            options.m_LicenseDir = argv[++i];
        }
        else if (strcmp(pszArg, "--outputfile") == 0)
        {
            if (i + 1 >= argc)
                return false;

            options.m_OutputFile = argv[++i];
        }
        else if (strstr(pszArg, "--") == pszArg || strstr(pszArg, "-") == pszArg)
        {
            printf("Unknown command line arg %s\n", argv[i]);
            return false;
        }
        else if (options.m_ExePath.empty())
        {
            options.m_ExePath = pszArg;
        }
        else
        {
            printf("Unknown command line arg %s\n", pszArg);
            return false;
        }
    }

    return true;
}

int main(int argc, char** argv)
{
    if (argc < 2)
    {
        printf("OOADump Usage\n");
        printf("--licensedir Where are the ea license files\n");
        printf("--outputfile (optional) Path to the dumped exe\n");
        return EXIT_SUCCESS;
    }

    psa_crypto_init();

    OOADumpOptions_t options = {};
    if (!ParseCommandLineOptions(argc, argv, options))
    {
        mbedtls_psa_crypto_free();
        printf("Bad args\n");
        return EXIT_FAILURE;
    }

    std::filesystem::path outputPath;

    if (options.m_OutputFile.empty())
    {
        std::filesystem::path tempPath = std::filesystem::path(options.m_ExePath);
        outputPath = tempPath.replace_extension(".unpacked" + tempPath.extension().string());
    }
    else
    {
        outputPath = options.m_OutputFile;
    }

    if (!outputPath.has_filename())
    {
        mbedtls_psa_crypto_free();
        printf("Invalid output directory\n");
        return EXIT_FAILURE;
    }

    const std::filesystem::path parentDirecotry = outputPath.parent_path();
    if (!parentDirecotry.empty())
    {
        std::error_code ec;
        std::filesystem::create_directories(parentDirecotry, ec);
        if (ec)
        {
            mbedtls_psa_crypto_free();
            printf("Invalid output directory\n");
            return EXIT_FAILURE;
        }
    }

    printf("License dir %s\n", options.m_LicenseDir.c_str());
    printf("Ouput file %s\n", outputPath.string().c_str());
    printf("Input file %s\n", options.m_ExePath.c_str());

    OOAUnpackCtx_s unpackCtx = {};
    if (!LoadPackedExe(unpackCtx, options.m_ExePath))
    {
        mbedtls_psa_crypto_free();
        printf("Failed to load packed executable, is file packed?\n");
        return EXIT_FAILURE;
    }

    if (!LoadKeyFromEnvVar(unpackCtx))
    {
        if (!LoadLicenseData(unpackCtx, options.m_LicenseDir.empty() ? "C:\\ProgramData\\Electronic Arts\\EA Services\\License" : options.m_LicenseDir))
        {
            mbedtls_psa_crypto_free();
            printf("Failed to load license data, have you installed this game before?\n");
            return EXIT_FAILURE;
        }
    }

    const bool bUnpackResult = UnpackExe(unpackCtx, outputPath);
    mbedtls_psa_crypto_free();

    if (bUnpackResult)
    {    
        printf("Unpack success\n");
        return EXIT_SUCCESS;
    }
    else
    {
        printf("Unpack Failed\n");
        return EXIT_FAILURE;
    }
}
