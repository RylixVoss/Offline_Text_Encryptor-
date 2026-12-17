//
//  main.swift
//  text_encryption
//
//  Created by one on 12/16/26.
//

import Foundation

import CommonCrypto

print("======================")
print("     Text Encryption")
print("        文本加密")
print("======================")
print("1.Enter text to encrypt ｜｜ 输入文本进行加密")
print("2.Enter (exit) to exit ｜｜ 输入(exit)退出")
print("============================================")

while true{
    print("Please enter ｜｜ 请输入：")
    let user_enter = readLine()
    
    if user_enter?.lowercased() == "exit"{
        print("Exited || 已退出")
        break
    }
    if let user_enter = user_enter{
        print("Please enter password ｜｜ 请输入密码")
        let data = Data(user_enter.utf8)
        let user_pass = readLine()
        if let user_pass = user_pass{
            let data_pass = Data(user_pass.utf8)
            var salt_data : [UInt8] = []
            for selt in 0..<8 {
                salt_data.append(UInt8.random(in: 0...255))
            }
            let salt_data2 = Data(salt_data)
            var derived_data = Data(count: 48)
            let derived = derived_data.count
            
            derived_data.withUnsafeMutableBytes { (derived_bytes: UnsafeMutablePointer<UInt8>) in
                
                data_pass.withUnsafeBytes { (data_pass_bytes: UnsafePointer<CChar>) in
                    
                    salt_data2.withUnsafeBytes { (salt_data2_bytes: UnsafePointer<UInt8>) in
                        
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        data_pass_bytes,
                        data_pass.count,
                        salt_data2_bytes,
                        salt_data2.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        600_000,
                        derived_bytes,
                        derived,
                        )
                    }
                }
            }
            let aes_key = derived_data.prefix(32)
            let aes_ivl = derived_data.suffix(16)
            var encrypted_data = Data(count:data.count+kCCBlockSizeAES128)
            var encrypted_data_count = 0

            aes_key.withUnsafeBytes { (key_bytes: UnsafeRawBufferPointer) in

                aes_ivl.withUnsafeBytes { (iv_bytes: UnsafeRawBufferPointer) in

                    data.withUnsafeBytes { (data_bytes: UnsafeRawBufferPointer) in

                        encrypted_data.withUnsafeMutableBytes { (encrypted_bytes: UnsafeMutableRawBufferPointer) in

                            CCCrypt(
                                CCOperation(kCCEncrypt),
                                CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(kCCOptionPKCS7Padding),
                                key_bytes.baseAddress,
                                aes_key.count,
                                iv_bytes.baseAddress,
                                data_bytes.baseAddress,
                                data.count,
                                encrypted_bytes.baseAddress,
                                encrypted_bytes.count,
                                &encrypted_data_count
                            )

                        }

                    }

                }
                
            }

            encrypted_data = Data(encrypted_data.prefix(encrypted_data_count))
            var ciphertext = Data("Salted__".utf8)
            ciphertext.append(salt_data2)
            ciphertext.append(encrypted_data)
            let base64 = ciphertext.base64EncodedString()
            print("printf '%s' '\(base64)' | openssl enc -d -aes-256-cbc -a -A -pbkdf2 -iter 600000 -md sha256")
            }
            }
        }


