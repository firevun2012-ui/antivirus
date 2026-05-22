import os
import re
import threading
import tkinter as tk
from tkinter import filedialog, scrolledtext
from datetime import datetime


class VirusSavar:
    def __init__(self, root):
        self.root = root
        self.root.title("🛡️ VirüsSavar")
        self.root.geometry("450x650")
        self.root.configure(bg="#1a1a1a")

        # YARA kurallarını yükle
        self.virus_imzalari = []
        self.yara_yukle()

        self.taranan = 0
        self.tehdit = 0
        self.taramaniyor = False

        self.setup_ui()

    def yara_yukle(self):
        """virustanimlari.yar dosyasını oku"""
        yara_dosya = "virustanimlari.yar"

        if not os.path.exists(yara_dosya):
            with open(yara_dosya, "w", encoding="utf-8") as f:
                f.write('''rule SMS_Bomb { strings: $a = "sms" $b = "bomb" condition: $a or $b }
rule Hack { strings: $a = "hack" $b = "crack" $c = "keygen" condition: $a or $b or $c }
rule Spy { strings: $a = "spy" $b = "keylog" $c = "casus" condition: $a or $b or $c }
rule Trojan { strings: $a = "trojan" $b = "ransom" $c = "fidye" condition: $a or $b or $c }
rule Phish { strings: $a = "phish" $b = "fake" $c = "sahte" condition: $a or $b or $c }
rule Virus { strings: $a = "virus" $b = "malware" $c = "zararli" condition: $a or $b or $c }
''')

        with open(yara_dosya, "r", encoding="utf-8") as f:
            icerik = f.read()

        # Basit parse
        for line in icerik.split('\n'):
            if '"' in line and '=' in line:
                imza = line.split('"')[1]
                if len(imza) > 2:
                    kural_adi = line.split('rule')[1].split('{')[0].strip() if 'rule' in line else "bilinmeyen"
                    self.virus_imzalari.append({"adi": kural_adi, "imza": imza})

        print(f"✅ {len(self.virus_imzalari)} virüs imzası yüklendi")

    def setup_ui(self):
        tk.Label(self.root, text="🛡️ VİRÜSSAVAR",
                 font=("Arial", 24, "bold"), fg="#3498db", bg="#1a1a1a").pack(pady=15)

        tk.Button(self.root, text="📱 GENEL TARA (TÜM DOSYALAR)", font=("Arial", 12),
                  bg="#3498db", fg="white", height=2,
                  command=self.genel_tara).pack(fill="x", padx=20, pady=5)

        tk.Button(self.root, text="📁 DOSYA TARA (TEK DOSYA)", font=("Arial", 12),
                  bg="#2ecc71", fg="white", height=2,
                  command=self.dosya_tara).pack(fill="x", padx=20, pady=5)

        # Durdur butonu
        self.durdu_btn = tk.Button(self.root, text="⏹️ DURDUR", font=("Arial", 12),
                                   bg="#e74c3c", fg="white", height=1,
                                   command=self.taramayi_durdur)

        self.stats_label = tk.Label(self.root, text=f"📊 0 dosya | 0 tehdit | {len(self.virus_imzalari)} imza",
                                    font=("Arial", 9), fg="#3498db", bg="#1a1a1a")
        self.stats_label.pack(pady=5)

        # İlerleme
        self.progress_label = tk.Label(self.root, text="", font=("Arial", 8), fg="#666", bg="#1a1a1a")
        self.progress_label.pack()

        self.sonuc = scrolledtext.ScrolledText(self.root, height=18,
                                               bg="#2c3e50", fg="#00ff00",
                                               font=("Consolas", 8))
        self.sonuc.pack(fill="both", expand=True, padx=10, pady=5)

        self.durum = tk.Label(self.root, text="🟢 HAZIR", fg="#00ff00", bg="#1a1a1a")
        self.durum.pack(pady=5)

    def virus_kontrol(self, metin):
        metin_lower = metin.lower()
        for imza in self.virus_imzalari:
            if imza["imza"].lower() in metin_lower:
                return imza["adi"]
        return None

    def taramayi_durdur(self):
        self.taramaniyor = False
        self.durum.config(text="🟡 DURDURULDU", fg="#ffff00")

    def genel_tara(self):
        if self.taramaniyor:
            return
        threading.Thread(target=self._genel_tara).start()

    def _genel_tara(self):
        self.taramaniyor = True
        self.durum.config(text="🟠 TARANIYOR...", fg="#ffa500")
        self.durdu_btn.pack(fill="x", padx=20, pady=5)
        self.sonuc.delete(1.0, tk.END)
        self.taranan = 0
        self.tehdit = 0

        # GERÇEK DOSYA YOLLARI
        taranacak_klasorler = [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Desktop"),
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/AppData/Local/Temp"),
        ]

        self.sonuc.insert(tk.END, "🔍 GERÇEK DOSYA TARAMASI BAŞLADI...\n")
        self.sonuc.insert(tk.END, "=" * 50 + "\n\n")

        for klasor in taranacak_klasorler:
            if not self.taramaniyor:
                break
            if os.path.exists(klasor):
                self.sonuc.insert(tk.END, f"📁 Klasör: {klasor}\n")
                self._tara_klasor(klasor)

        self.taramaniyor = False
        self.durum.config(text="🟢 TARAMA BİTTİ", fg="#00ff00")
        self.durdu_btn.pack_forget()

        self.sonuc.insert(tk.END, "\n" + "=" * 50 + "\n")
        self.sonuc.insert(tk.END, f"✅ TARAMA BİTTİ!\n")
        self.sonuc.insert(tk.END, f"📊 {self.taranan} dosya tarandı\n")
        self.sonuc.insert(tk.END, f"⚠️ {self.tehdit} tehdit bulundu\n")

    def _tara_klasor(self, klasor):
        try:
            for root, dirs, files in os.walk(klasor):
                if not self.taramaniyor:
                    break
                for dosya in files[:50]:  # Her klasörde max 50 dosya (hızlı olsun)
                    if not self.taramaniyor:
                        break
                    dosya_yolu = os.path.join(root, dosya)
                    self.taranan += 1

                    # İlerleme göster
                    self.progress_label.config(text=f"Taranıyor: {dosya[:30]}...")
                    self.stats_label.config(text=f"📊 {self.taranan} dosya | {self.tehdit} tehdit")

                    # Sadece belirli uzantıları tara
                    uzantilar = ['.exe', '.apk', '.dll', '.bat', '.sh', '.vbs', '.ps1', '.py', '.txt']
                    if any(dosya.endswith(uz) for uz in uzantilar):
                        try:
                            with open(dosya_yolu, 'r', encoding='utf-8', errors='ignore') as f:
                                icerik = f.read()[:5000]

                            virus = self.virus_kontrol(dosya + " " + icerik)

                            if virus:
                                self.tehdit += 1
                                self.sonuc.insert(tk.END, f"⚠️ {dosya} -> {virus}\n", "tehdit")
                            else:
                                self.sonuc.insert(tk.END, f"✅ {dosya}\n", "temiz")
                        except:
                            # Binary dosyalar için sadece ismi kontrol et
                            virus = self.virus_kontrol(dosya)
                            if virus:
                                self.tehdit += 1
                                self.sonuc.insert(tk.END, f"⚠️ {dosya} -> {virus}\n", "tehdit")

                    self.sonuc.see(tk.END)
                    self.root.update()
        except:
            pass

        self.sonuc.tag_config("tehdit", foreground="#ff0000")
        self.sonuc.tag_config("temiz", foreground="#00ff00")

    def dosya_tara(self):
        if self.taramaniyor:
            return
        dosya = filedialog.askopenfilename(title="Dosya Seç")
        if dosya:
            threading.Thread(target=self._dosya_tara, args=(dosya,)).start()

    def _dosya_tara(self, dosya_yolu):
        self.taramaniyor = True
        self.durum.config(text="🟠 DOSYA TARANIYOR...", fg="#ffa500")
        self.sonuc.delete(1.0, tk.END)

        dosya_adi = os.path.basename(dosya_yolu)
        self.sonuc.insert(tk.END, f"📄 Dosya: {dosya_adi}\n")
        self.sonuc.insert(tk.END, f"📁 Yol: {dosya_yolu}\n\n")

        icerik = ""
        try:
            with open(dosya_yolu, 'r', encoding='utf-8', errors='ignore') as f:
                icerik = f.read()[:10000]
        except:
            pass

        virus = self.virus_kontrol(dosya_adi + " " + icerik)

        if virus:
            self.tehdit += 1
            self.sonuc.insert(tk.END, f"⚠️ VİRÜS TESPİT EDİLDİ!\n", "tehdit")
            self.sonuc.insert(tk.END, f"🦠 Virüs: {virus}\n", "tehdit")
            self.durum.config(text="🔴 VİRÜS BULUNDU!", fg="#ff0000")
        else:
            self.sonuc.insert(tk.END, f"✅ DOSYA TEMİZ\n", "temiz")
            self.durum.config(text="🟢 TEMİZ", fg="#00ff00")

        self.sonuc.tag_config("tehdit", foreground="#ff0000")
        self.sonuc.tag_config("temiz", foreground="#00ff00")
        self.stats_label.config(text=f"📊 {self.taranan + 1} dosya | {self.tehdit} tehdit")
        self.taramaniyor = False


# Çalıştır
if __name__ == "__main__":
    root = tk.Tk()
    app = VirusSavar(root)
    root.mainloop()