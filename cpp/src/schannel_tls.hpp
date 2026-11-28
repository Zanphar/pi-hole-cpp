// Windows Schannel TLS server support for the C++ FTL clone.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// Header-only so the rest of the server can stay free of platform TLS code.
// The server presents a PKCS#12 (PFX) certificate. When none exists it creates
// a self-signed certificate for the host name and stores it as a password-less
// PFX so the next start reuses it.

#pragma once

#if defined(_WIN32)

#ifndef SECURITY_WIN32
#define SECURITY_WIN32 1
#endif

#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schnlsp.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "ftl_net.hpp"
#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"

namespace zanhole {
namespace schannel {

inline std::wstring widen(const std::string& value) {
    return std::wstring(value.begin(), value.end());
}

class Server {
  public:
    Server() = default;
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    ~Server() { release(); }

    // Loads `path` when it exists, otherwise creates a self-signed certificate
    // for `common_name` and writes it there. With `allow_regenerate`, a file
    // that cannot be used as a server certificate is replaced instead of
    // leaving the web interface without TLS.
    bool load_or_create(const std::string& path, const std::string& common_name,
                        bool allow_regenerate, std::string& error,
                        const std::vector<std::string>& extra_names = {}) {
        if (fsx::is_file(path)) {
            const bool imported = import_pfx(path, error);
            if (imported && (covers_names(extra_names) || !allow_regenerate))
                return acquire(error);
            if (!imported && !allow_regenerate) return false;
            if (imported) {
                // Certificates made by older builds carry only a common name,
                // which browsers no longer accept, and a newly configured name
                // may not be covered yet.
                std::cerr << "zanhole-FTL: warning: the stored TLS certificate does not name "
                             "every host this server answers for; generating a new "
                             "self-signed certificate\n";
            } else {
                std::cerr << "zanhole-FTL: warning: " << error
                          << "; generating a new self-signed certificate\n";
            }
            error.clear();
            release();
        }
        if (!create_self_signed(common_name, extra_names, error)) return false;
        if (!export_pfx(path))
            std::cerr << "zanhole-FTL: warning: could not save the generated TLS certificate to "
                      << path << "\n";
        return acquire(error);
    }

    class Connection {
      public:
        Connection() = default;
        Connection(const Connection&) = delete;
        Connection& operator=(const Connection&) = delete;

        ~Connection() {
            if (have_context_) DeleteSecurityContext(&context_);
        }

        bool handshake(ftlnet::socket_t socket, Server& server) {
            socket_ = socket;
            std::vector<char> input;
            char buffer[16384];
            bool need_more = true;
            for (;;) {
                if (need_more) {
                    const int received =
                        recv(socket_, buffer, static_cast<int>(sizeof(buffer)), 0);
                    if (received <= 0) return false;
                    input.insert(input.end(), buffer, buffer + received);
                    need_more = false;
                }

                SecBuffer in_buffers[2];
                in_buffers[0].BufferType = SECBUFFER_TOKEN;
                in_buffers[0].cbBuffer = static_cast<unsigned long>(input.size());
                in_buffers[0].pvBuffer = input.empty() ? nullptr : input.data();
                in_buffers[1].BufferType = SECBUFFER_EMPTY;
                in_buffers[1].cbBuffer = 0;
                in_buffers[1].pvBuffer = nullptr;
                SecBufferDesc in_desc{SECBUFFER_VERSION, 2, in_buffers};

                SecBuffer out{};
                out.BufferType = SECBUFFER_TOKEN;
                SecBufferDesc out_desc{SECBUFFER_VERSION, 1, &out};

                DWORD attributes = 0;
                TimeStamp expiry{};
                // On continuation calls Schannel must not receive the same handle
                // as both the old and the new context; phNewContext is NULL then.
                const bool continuing = have_context_;
                const SECURITY_STATUS status = AcceptSecurityContext(
                    &server.credentials_, continuing ? &context_ : nullptr, &in_desc,
                    ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                        ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM,
                    SECURITY_NATIVE_DREP, continuing ? nullptr : &context_, &out_desc,
                    &attributes, &expiry);
                have_context_ = true;

                if (out.cbBuffer > 0) {
                    const bool sent =
                        ftlnet::send_all(socket_, out.pvBuffer, out.cbBuffer) != 0;
                    FreeContextBuffer(out.pvBuffer);
                    if (!sent) return false;
                } else if (out.pvBuffer) {
                    FreeContextBuffer(out.pvBuffer);
                }

                std::vector<char> extra;
                if (in_buffers[1].BufferType == SECBUFFER_EXTRA &&
                    in_buffers[1].cbBuffer > 0 &&
                    in_buffers[1].cbBuffer <= input.size()) {
                    const char* start = input.data() + input.size() - in_buffers[1].cbBuffer;
                    extra.assign(start, start + in_buffers[1].cbBuffer);
                }

                if (status == SEC_E_OK) {
                    encrypted_ = std::move(extra);
                    break;
                }
                if (status == SEC_E_INCOMPLETE_MESSAGE) {
                    need_more = true;
                    continue;
                }
                if (status != SEC_I_CONTINUE_NEEDED) {
                    std::cerr << "zanhole-FTL: TLS handshake failed (0x" << std::hex << status
                              << std::dec << ")\n";
                    return false;
                }

                input = std::move(extra);
                need_more = input.empty();
            }

            return QueryContextAttributes(&context_, SECPKG_ATTR_STREAM_SIZES, &sizes_) ==
                   SEC_E_OK;
        }

        int read(char* data, int length) {
            if (length <= 0) return 0;
            while (plain_.empty()) {
                if (!decrypt_record()) return -1;
            }
            const std::size_t count =
                std::min(static_cast<std::size_t>(length), plain_.size());
            std::memcpy(data, plain_.data(), count);
            plain_.erase(plain_.begin(), plain_.begin() + count);
            return static_cast<int>(count);
        }

        bool write(const char* data, std::size_t length) {
            while (length > 0) {
                const std::size_t chunk =
                    std::min(length, static_cast<std::size_t>(sizes_.cbMaximumMessage));
                std::vector<char> record(sizes_.cbHeader + chunk + sizes_.cbTrailer);
                SecBuffer buffers[4];
                buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
                buffers[0].cbBuffer = sizes_.cbHeader;
                buffers[0].pvBuffer = record.data();
                buffers[1].BufferType = SECBUFFER_DATA;
                buffers[1].cbBuffer = static_cast<unsigned long>(chunk);
                buffers[1].pvBuffer = record.data() + sizes_.cbHeader;
                std::memcpy(buffers[1].pvBuffer, data, chunk);
                buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
                buffers[2].cbBuffer = sizes_.cbTrailer;
                buffers[2].pvBuffer = record.data() + sizes_.cbHeader + chunk;
                buffers[3].BufferType = SECBUFFER_EMPTY;
                buffers[3].cbBuffer = 0;
                buffers[3].pvBuffer = nullptr;
                SecBufferDesc desc{SECBUFFER_VERSION, 4, buffers};
                if (EncryptMessage(&context_, 0, &desc, 0) != SEC_E_OK) return false;
                for (int i = 0; i < 3; ++i) {
                    if (buffers[i].cbBuffer == 0) continue;
                    if (!ftlnet::send_all(socket_, buffers[i].pvBuffer, buffers[i].cbBuffer))
                        return false;
                }
                data += chunk;
                length -= chunk;
            }
            return true;
        }

      private:
        bool receive_more() {
            char buffer[16384];
            const int received =
                recv(socket_, buffer, static_cast<int>(sizeof(buffer)), 0);
            if (received <= 0) return false;
            encrypted_.insert(encrypted_.end(), buffer, buffer + received);
            return true;
        }

        bool decrypt_record() {
            for (;;) {
                if (encrypted_.empty() && !receive_more()) return false;
                // Schannel requires exactly one SECBUFFER_DATA plus three
                // SECBUFFER_EMPTY output buffers; it splits the record itself.
                SecBuffer buffers[4];
                buffers[0].BufferType = SECBUFFER_DATA;
                buffers[0].cbBuffer = static_cast<unsigned long>(encrypted_.size());
                buffers[0].pvBuffer = encrypted_.data();
                for (int i = 1; i < 4; ++i) {
                    buffers[i].BufferType = SECBUFFER_EMPTY;
                    buffers[i].cbBuffer = 0;
                    buffers[i].pvBuffer = nullptr;
                }
                SecBufferDesc desc{SECBUFFER_VERSION, 4, buffers};

                ULONG quality = 0;
                const SECURITY_STATUS status =
                    DecryptMessage(&context_, &desc, 0, &quality);
                if (status == SEC_E_INCOMPLETE_MESSAGE) {
                    if (!receive_more()) return false;
                    continue;
                }
                if (status == SEC_I_CONTEXT_EXPIRED) return false;
                if (status != SEC_E_OK) {
                    std::cerr << "zanhole-FTL: TLS decryption failed (0x" << std::hex << status
                              << std::dec << ")\n";
                    return false;
                }

                std::size_t extra = 0;
                for (const auto& buffer : buffers) {
                    if (buffer.BufferType == SECBUFFER_DATA && buffer.cbBuffer > 0) {
                        const char* start = static_cast<const char*>(buffer.pvBuffer);
                        plain_.insert(plain_.end(), start, start + buffer.cbBuffer);
                    }
                    if (buffer.BufferType == SECBUFFER_EXTRA) extra = buffer.cbBuffer;
                }
                const std::size_t consumed = encrypted_.size() - extra;
                encrypted_.erase(encrypted_.begin(),
                                 encrypted_.begin() + static_cast<std::ptrdiff_t>(consumed));
                return true;
            }
        }

        ftlnet::socket_t socket_ = ftlnet::kInvalidSocket;
        CtxtHandle context_{};
        bool have_context_ = false;
        SecPkgContext_StreamSizes sizes_{};
        std::vector<char> encrypted_;
        std::vector<char> plain_;
    };

    std::unique_ptr<Connection> accept(ftlnet::socket_t socket) {
        auto connection = std::make_unique<Connection>();
        if (!connection->handshake(socket, *this)) return nullptr;
        return connection;
    }

  private:
    void release() {
        if (has_credentials_) {
            FreeCredentialsHandle(&credentials_);
            has_credentials_ = false;
        }
        if (certificate_) {
            CertFreeCertificateContext(certificate_);
            certificate_ = nullptr;
        }
        if (key_) {
            CryptDestroyKey(key_);
            key_ = 0;
        }
        if (provider_) {
            CryptReleaseContext(provider_, 0);
            provider_ = 0;
        }
        if (store_) {
            CertCloseStore(store_, 0);
            store_ = nullptr;
        }
    }

    // Certificates made by older builds carry a common name only, which
    // browsers no longer accept. A generated certificate is also replaced when
    // a name it should cover (a newly added Local DNS Record, say) is missing.
    bool covers_names(const std::vector<std::string>& extra_names) const {
        if (!certificate_ || !certificate_->pCertInfo) return false;
        const CERT_INFO* info = certificate_->pCertInfo;
        for (DWORD at = 0; at < info->cExtension; ++at) {
            const CERT_EXTENSION& extension = info->rgExtension[at];
            if (!extension.pszObjId ||
                std::strcmp(extension.pszObjId, szOID_SUBJECT_ALT_NAME2) != 0)
                continue;
            CERT_ALT_NAME_INFO* names = nullptr;
            DWORD size = 0;
            if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME,
                                     extension.Value.pbData, extension.Value.cbData,
                                     CRYPT_DECODE_ALLOC_FLAG, nullptr, &names, &size))
                return false;
            bool covered = true;
            for (const auto& wanted : extra_names) {
                const std::wstring wide = widen(wanted);
                bool found = false;
                for (DWORD index = 0; index < names->cAltEntry; ++index) {
                    const CERT_ALT_NAME_ENTRY& entry = names->rgAltEntry[index];
                    if (entry.dwAltNameChoice != CERT_ALT_NAME_DNS_NAME) continue;
                    if (entry.pwszDNSName && _wcsicmp(entry.pwszDNSName, wide.c_str()) == 0) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    covered = false;
                    break;
                }
            }
            LocalFree(names);
            return covered;
        }
        return false;
    }

    bool import_pfx(const std::string& path, std::string& error) {
        auto data = fsx::read_file(path);
        if (!data || data->empty()) {
            error = "cannot read " + path;
            return false;
        }
        CRYPT_DATA_BLOB blob{};
        blob.cbData = static_cast<DWORD>(data->size());
        blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(data->data()));
        store_ = PFXImportCertStore(&blob, nullptr, 0);
        if (!store_) {
            error = "cannot import " + path + " (a password-less PKCS#12/PFX file is required)";
            return false;
        }
        certificate_ = CertFindCertificateInStore(
            store_, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY,
            nullptr, nullptr);
        if (!certificate_) {
            error = "no certificate with a private key found in " + path;
            return false;
        }
        return true;
    }

    bool create_self_signed(const std::string& common_name,
                            const std::vector<std::string>& extra_names, std::string& error) {
        const std::wstring container = L"Zan-hole FTL " + widen(common_name) + L" " +
                                       std::to_wstring(GetTickCount64());
        if (!CryptAcquireContextW(&provider_, container.c_str(), nullptr, PROV_RSA_AES,
                                  CRYPT_NEWKEYSET)) {
            error = "cannot create a Windows key container (error " +
                    std::to_string(GetLastError()) + ")";
            return false;
        }
        if (!CryptGenKey(provider_, AT_KEYEXCHANGE, (2048 << 16) | CRYPT_EXPORTABLE, &key_)) {
            error = "cannot create a private key (error " + std::to_string(GetLastError()) +
                    ")";
            return false;
        }

        const std::wstring subject = L"CN=" + widen(common_name);
        DWORD name_size = 0;
        if (!CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR,
                            nullptr, nullptr, &name_size, nullptr)) {
            error = "cannot encode the certificate subject";
            return false;
        }
        std::vector<BYTE> name(name_size);
        if (!CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR,
                            nullptr, name.data(), &name_size, nullptr)) {
            error = "cannot encode the certificate subject";
            return false;
        }
        CERT_NAME_BLOB subject_blob{};
        subject_blob.cbData = name_size;
        subject_blob.pbData = name.data();

        // Browsers match a server certificate against its subject alternative
        // names only, so a certificate carrying just a common name is refused
        // for whatever name or address the interface is reached through. List
        // the host name together with the addresses of this machine.
        std::vector<std::wstring> names;
        std::vector<std::vector<BYTE>> addresses;
        auto add_name = [&](const std::string& value) {
            std::string entry = value;
            const auto slash = entry.find('/');
            if (slash != std::string::npos) entry.erase(slash);
            if (entry.empty()) return;
            std::array<BYTE, 16> raw{};
            if (InetPtonA(AF_INET, entry.c_str(), raw.data()) == 1) {
                addresses.emplace_back(raw.begin(), raw.begin() + 4);
            } else if (InetPtonA(AF_INET6, entry.c_str(), raw.data()) == 1) {
                addresses.emplace_back(raw.begin(), raw.begin() + 16);
            } else {
                names.push_back(widen(entry));
            }
        };
        add_name(common_name);
        add_name("localhost");
        // Names this server answers for (its Local DNS Records) are served over
        // HTTPS too, so the certificate has to name them as well.
        for (const auto& name : extra_names) add_name(name);
        for (const auto& address : platform::local_addresses()) add_name(address);

        std::vector<CERT_ALT_NAME_ENTRY> entries;
        entries.reserve(names.size() + addresses.size());
        for (auto& name : names) {
            CERT_ALT_NAME_ENTRY entry{};
            entry.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entry.pwszDNSName = const_cast<LPWSTR>(name.c_str());
            entries.push_back(entry);
        }
        for (auto& address : addresses) {
            CERT_ALT_NAME_ENTRY entry{};
            entry.dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            entry.IPAddress.cbData = static_cast<DWORD>(address.size());
            entry.IPAddress.pbData = address.data();
            entries.push_back(entry);
        }
        CERT_ALT_NAME_INFO alt_name{};
        alt_name.cAltEntry = static_cast<DWORD>(entries.size());
        alt_name.rgAltEntry = entries.data();

        CERT_EXTENSION extension{};
        extension.pszObjId = const_cast<char*>(szOID_SUBJECT_ALT_NAME2);
        extension.fCritical = FALSE;
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                 szOID_SUBJECT_ALT_NAME2, &alt_name, CRYPT_ENCODE_ALLOC_FLAG,
                                 nullptr, &extension.Value.pbData, &extension.Value.cbData)) {
            error = "cannot encode the certificate subject alternative names (error " +
                    std::to_string(GetLastError()) + ")";
            return false;
        }
        CERT_EXTENSIONS extensions{1, &extension};

        // The API signs with SHA-1 unless told otherwise, which current
        // browsers refuse to accept.
        CRYPT_ALGORITHM_IDENTIFIER signature{};
        signature.pszObjId = const_cast<char*>(szOID_RSA_SHA256RSA);

        SYSTEMTIME start{};
        GetSystemTime(&start);
        SYSTEMTIME end = start;
        end.wYear = static_cast<WORD>(end.wYear + 10);
        // Describe the container/key explicitly; without this the API looks for
        // a default key that does not exist (NTE_NO_KEY).
        CRYPT_KEY_PROV_INFO key_info{};
        key_info.pwszContainerName = const_cast<LPWSTR>(container.c_str());
        key_info.pwszProvName = const_cast<LPWSTR>(MS_ENH_RSA_AES_PROV_W);
        key_info.dwProvType = PROV_RSA_AES;
        key_info.dwKeySpec = AT_KEYEXCHANGE;
        certificate_ = CertCreateSelfSignCertificate(0, &subject_blob, 0, &key_info, &signature,
                                                     &start, &end, &extensions);
        LocalFree(extension.Value.pbData);
        if (!certificate_) {
            error = "cannot create the self-signed certificate (error " +
                    std::to_string(GetLastError()) + ")";
            return false;
        }
        return true;
    }

    bool export_pfx(const std::string& path) {
        HCERTSTORE memory = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0,
                                          CERT_STORE_CREATE_NEW_FLAG, nullptr);
        if (!memory) return false;
        bool ok =
            CertAddCertificateContextToStore(memory, certificate_, CERT_STORE_ADD_ALWAYS,
                                             nullptr) != FALSE;
        CRYPT_DATA_BLOB blob{};
        const DWORD flags = EXPORT_PRIVATE_KEYS;
        ok = ok && PFXExportCertStoreEx(memory, &blob, nullptr, nullptr, flags);
        if (ok && blob.cbData > 0) {
            std::vector<BYTE> data(blob.cbData);
            blob.pbData = data.data();
            ok = PFXExportCertStoreEx(memory, &blob, nullptr, nullptr, flags) != FALSE;
            if (ok) {
                fsx::write_file(
                    path, std::string(reinterpret_cast<const char*>(data.data()), data.size()),
                    0600);
            }
        } else {
            ok = false;
        }
        if (!ok)
            std::cerr << "zanhole-FTL: TLS certificate export failed (error "
                      << GetLastError() << ")\n";
        CertCloseStore(memory, 0);
        return ok;
    }

    bool acquire(std::string& error) {
        SCHANNEL_CRED cred{};
        cred.dwVersion = SCHANNEL_CRED_VERSION;
        cred.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
        cred.dwFlags = SCH_USE_STRONG_CRYPTO;
        cred.cCreds = 1;
        cred.paCred = &certificate_;
        TimeStamp expiry{};
        const SECURITY_STATUS status = AcquireCredentialsHandleW(
            nullptr, const_cast<LPWSTR>(L"Microsoft Unified Security Protocol Provider"),
            SECPKG_CRED_INBOUND, nullptr, &cred, nullptr, nullptr, &credentials_, &expiry);
        if (status != SEC_E_OK) {
            error = "cannot acquire Schannel credentials (0x" + std::to_string(status) + ")";
            return false;
        }
        has_credentials_ = true;
        return true;
    }

    CredHandle credentials_{};
    bool has_credentials_ = false;
    HCERTSTORE store_ = nullptr;
    PCCERT_CONTEXT certificate_ = nullptr;
    HCRYPTPROV provider_ = 0;
    HCRYPTKEY key_ = 0;

    friend class Connection;
};

}  // namespace schannel
}  // namespace zanhole

#endif  // _WIN32
