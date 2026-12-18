import time
import logging
import binascii
import pickle
from django.shortcuts import render, redirect
from django.http import HttpResponse
from django.core.files.base import ContentFile
from .crypto_utils import HybridCrypto
from .models import PesertaSertifikat

logger = logging.getLogger('security_logger')
mesin_kripto = HybridCrypto()

def get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')

def login_view(request):
    if request.method == 'POST':
        username_input = request.POST.get('username')
        password_input = request.POST.get('password')

        try:
            peserta = PesertaSertifikat.objects.get(
                username=username_input,
                password=password_input
            )

            if not peserta.status_enkripsi or not peserta.file_sertifikat:
                return HttpResponse(
                    "<h1>Sertifikat Belum Tersedia</h1>"
                    "<p>Sertifikat Anda belum diunggah atau belum diproses enkripsi oleh Admin.</p>",
                    status=404
                )

            # === ALUR DEKRIPSI ===
            # 1. Baca data biner (.enc) dari storage server
            with peserta.file_sertifikat.open('rb') as f:
                paket_bytes = f.read()

            # 2. Kembalikan wujud Bytes menjadi Dictionary menggunakan Pickle
            paket_enkripsi = pickle.loads(paket_bytes)

            try:
                # ==========================================
                # ⏱️ STOPWATCH DEKRIPSI DIMULAI
                # ==========================================
                start_time_dekripsi = time.perf_counter()

                # 3. Dekripsi file
                data_siap_unduh = mesin_kripto.decrypt_file(paket_enkripsi)

                # ==========================================
                # ⏱️ STOPWATCH DEKRIPSI BERHENTI
                # ==========================================
                end_time_dekripsi = time.perf_counter()
                waktu_dekripsi = end_time_dekripsi - start_time_dekripsi

                # Menampilkan log metrik ke Terminal Ubuntu
                print("\n" + "=" * 55)
                print("⏱️ DATA PAPER JUTISI - PERFORMA DEKRIPSI AES-RSA")
                print(f"Waktu Komputasi  : {waktu_dekripsi:.4f} detik")
                print("=" * 55 + "\n")

            except Exception as e:
                return HttpResponse(
                    f"Gagal mendekripsi file! Sistem mendeteksi kerusakan data. Error: {str(e)}",
                    status=500
                )

            response = HttpResponse(data_siap_unduh, content_type='application/pdf')
            response['Content-Disposition'] = f'attachment; filename="E-Sertifikat_{peserta.nama_peserta}.pdf"'
            return response

        except PesertaSertifikat.DoesNotExist:
            # Catat IP ke auth_fail.log untuk dipantau dan diblokir Fail2Ban
            ip_address = get_client_ip(request)
            logger.warning(ip_address)

            # Simpan pesan error sementara di session lalu redirect ke GET (pola PRG)
            request.session['login_error'] = 'Kredensial Tidak Valid! Aktivitas login gagal telah dicatat.'
            return redirect(request.path)

    # Ambil pesan error lalu hapus dari session agar hilang saat di-refresh
    error_message = request.session.pop('login_error', None)
    return render(request, 'login.html', {'error_message': error_message})

# ==========================================
# FUNGSI ADMIN UPLOAD
# ==========================================
def admin_upload_view(request):
    crypto_log = None
    daftar_peserta = PesertaSertifikat.objects.all()

    if request.method == 'POST':
        peserta_id = request.POST.get('peserta_id')
        file_pdf_asli = request.FILES.get('file_sertifikat')

        if peserta_id and file_pdf_asli:
            peserta = PesertaSertifikat.objects.get(id=peserta_id)

            data_mentah = file_pdf_asli.read()
            ukuran_asli = len(data_mentah)

            # ==========================================
            # ⏱️ STOPWATCH ENKRIPSI DIMULAI
            # ==========================================
            start_time_enkripsi = time.perf_counter()

            # 1. Enkripsi (Menghasilkan Dictionary)
            paket_enkripsi = mesin_kripto.encrypt_file(data_mentah)

            # ==========================================
            # ⏱️ STOPWATCH ENKRIPSI BERHENTI
            # ==========================================
            end_time_enkripsi = time.perf_counter()
            waktu_enkripsi = end_time_enkripsi - start_time_enkripsi

            # Menampilkan log metrik ke Terminal Ubuntu untuk data JUTISI
            print("\n" + "=" * 55)
            print("⏱️ DATA PAPER JUTISI - PERFORMA ENKRIPSI AES-RSA")
            print(f"Ukuran File Asli : {ukuran_asli} bytes")
            print(f"Waktu Komputasi  : {waktu_enkripsi:.4f} detik")
            print("=" * 55 + "\n")

            # 2. Ubah Dictionary Kripto menjadi format Bytes biner menggunakan Pickle
            paket_bytes = pickle.dumps(paket_enkripsi)

            # 3. Simpan wujud biner tersebut sebagai file .enc
            nama_file_baru = f"Sertif_{peserta.username}.enc"
            peserta.file_sertifikat.save(nama_file_baru, ContentFile(paket_bytes))
            peserta.status_enkripsi = True
            peserta.save()

            # 4. TANGKAP LOG HEXADECIMAL UNTUK LAYAR
            sample_hex = binascii.hexlify(paket_bytes[:32]).decode('utf-8').upper()

            crypto_log = {
                'peserta': peserta.nama_peserta,
                'ukuran_asli': f"{ukuran_asli} bytes",
                'ukuran_enkripsi': f"{len(paket_bytes)} bytes",
                'info_aes': "AES-256-GCM (Keysize: 32 bytes)",
                'info_rsa': "RSA-OAEP (Keysize: 2048 bit)",
                'sample_ciphertext': f"{sample_hex}...",
                'status': 'SUKSES: File PDF asli telah dihancurkan dari memori dan diubah menjadi Ciphertext.'
            }

    return render(request, 'admin_dashboard.html', {
        'daftar_peserta': daftar_peserta,
        'crypto_log': crypto_log
    })