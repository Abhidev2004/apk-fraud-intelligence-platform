#!/usr/bin/env python3
import os
import random
import shutil
import string
import subprocess
import zipfile

BASE_APK = "demo_apks/crackme0.apk"
OUT_DIR = "demo_apks/campaign"
KEYSTORE = "demo_apks/fraud_campaign.jks"
KEY_PASS = "password123"
ALIAS = "fraudkey"

SHARED_URL = "https://c2.russian-banker-fraud.com/login"

def generate_keystore():
    if os.path.exists(KEYSTORE):
        os.remove(KEYSTORE)
    
    cmd = [
        "keytool", "-genkey", "-v",
        "-keystore", KEYSTORE,
        "-alias", ALIAS,
        "-keypass", KEY_PASS,
        "-storepass", KEY_PASS,
        "-keyalg", "RSA",
        "-keysize", "2048",
        "-validity", "10000",
        "-dname", "CN=Fake Developer, OU=Mobile, O=Fraud Inc, L=Moscow, ST=Moscow, C=RU"
    ]
    print("Generating shared fake certificate...")
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def inject_and_repack(index: int) -> str:
    out_apk = os.path.join(OUT_DIR, f"fraud_variant_{index}.apk")
    
    # We will read the base apk, copy all files, but strip existing META-INF (signatures)
    # and add a new config file with our shared URL and some random junk to change SHA256.
    
    with zipfile.ZipFile(BASE_APK, 'r') as zin:
        with zipfile.ZipFile(out_apk, 'w') as zout:
            for item in zin.infolist():
                if item.filename.startswith("META-INF/"):
                    continue # strip old signatures
                zout.writestr(item, zin.read(item.filename))
            
            # Inject shared C2 URL
            junk = "".join(random.choices(string.ascii_letters, k=20))
            config_content = f'{{"c2": "{SHARED_URL}", "variant": "{junk}"}}'
            zout.writestr(f"assets/fraud_config_{index}.json", config_content)
            
    return out_apk

def sign_apk(apk_path: str):
    cmd = [
        "jarsigner", "-verbose",
        "-sigalg", "SHA1withRSA",
        "-digestalg", "SHA1",
        "-keystore", KEYSTORE,
        "-storepass", KEY_PASS,
        apk_path,
        ALIAS
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    generate_keystore()
    
    for i in range(1, 4):
        print(f"Creating Fraud Variant {i}...")
        apk = inject_and_repack(i)
        print(f"Signing {apk} with shared certificate...")
        sign_apk(apk)
    
    print("\nCampaign generation complete! Uploading them to the platform now...")

if __name__ == "__main__":
    main()
