import requests
import ssl
import socket
from urllib.parse import urlparse
from bs4 import BeautifulSoup # Cần cài đặt: pip install beautifulsoup4 requests

def check_security_headers(headers):
    """Kiểm tra sự hiện diện của các HTTP security headers quan trọng."""
    print("\n--- Kiểm tra Security Headers ---")
    security_headers = {
        "Strict-Transport-Security": False, # Bắt buộc HTTPS
        "Content-Security-Policy": False,   # Giảm nguy cơ XSS
        "X-Content-Type-Options": False,    # Ngăn trình duyệt đoán MIME type
        "X-Frame-Options": False,           # Ngăn chặn Clickjacking
        "Referrer-Policy": False,           # Kiểm soát thông tin referrer
        "Permissions-Policy": False         # (Trước đây là Feature-Policy) Kiểm soát API trình duyệt
    }
    found_headers = []
    missing_headers = []

    for header, found in security_headers.items():
        if header.lower() in (h.lower() for h in headers.keys()):
            security_headers[header] = True
            found_headers.append(f"[+] {header}: Có vẻ đã được cấu hình.")
        else:
            missing_headers.append(f"[-] {header}: KHÔNG TÌM THẤY - Nên cấu hình.")

    if found_headers:
        print("\nHeaders đã tìm thấy:")
        for h in found_headers: print(h)

    if missing_headers:
        print("\nHeaders bị thiếu hoặc nên xem xét:")
        for h in missing_headers: print(h)

def check_https(url):
    """Kiểm tra xem website có sử dụng HTTPS và cấu hình TLS/SSL cơ bản."""
    print("\n--- Kiểm tra HTTPS và TLS/SSL ---")
    parsed_url = urlparse(url)
    hostname = parsed_url.netloc

    if parsed_url.scheme != 'https':
        print(f"[-] Cảnh báo: Website không được truy cập qua HTTPS mặc định ({url}). Nên chuyển hướng sang HTTPS.")
        # Thử kết nối HTTPS nếu URL ban đầu là HTTP
        https_url = f"https://{hostname}{parsed_url.path or '/'}"
        try:
            response = requests.get(https_url, timeout=10, allow_redirects=True)
            if response.url.startswith('https://'):
                 print(f"[+] Có thể truy cập qua HTTPS: {response.url}")
                 url = response.url # Cập nhật url để kiểm tra tiếp
                 parsed_url = urlparse(url)
                 hostname = parsed_url.netloc
            else:
                 print(f"[-] Không thể tự động truy cập HTTPS hoặc bị chuyển hướng lại HTTP.")
                 return url, False # Trả về URL gốc và trạng thái HTTPS thất bại
        except requests.exceptions.RequestException as e:
             print(f"[-] Lỗi khi cố gắng kết nối HTTPS tới {https_url}: {e}")
             return url, False

    print(f"[+] Website đang sử dụng HTTPS: {url}")

    # Kiểm tra chi tiết hơn về SSL/TLS (yêu cầu thư viện phức tạp hơn như sslyze)
    # Đây là kiểm tra rất cơ bản
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                print(f"[+] Chứng chỉ TLS/SSL hợp lệ cho: {hostname}")
                # Có thể thêm kiểm tra phiên bản TLS/SSL ở đây (phức tạp hơn)
                # print(f"    Phiên bản TLS/SSL: {ssock.version()}")
    except ssl.SSLError as e:
        print(f"[-] Lỗi xác thực chứng chỉ TLS/SSL: {e}")
    except socket.gaierror:
         print(f"[-] Không thể phân giải tên miền: {hostname}")
    except socket.timeout:
        print(f"[-] Hết thời gian chờ kết nối tới {hostname}:443")
    except Exception as e:
        print(f"[-] Lỗi không xác định khi kiểm tra SSL/TLS: {e}")

    return url, True # Trả về URL (có thể đã được cập nhật lên https) và trạng thái HTTPS OK

def check_server_info(headers):
    """Kiểm tra xem header Server có tiết lộ quá nhiều thông tin không."""
    print("\n--- Kiểm tra Tiết lộ Thông tin Server ---")
    if 'Server' in headers:
        server_info = headers['Server']
        print(f"[-] Header 'Server' được tìm thấy: {server_info}")
        print("    => Nên cấu hình web server để ẩn hoặc giảm thiểu thông tin này (phiên bản cụ thể).")
    else:
        print("[+] Header 'Server' không tìm thấy hoặc đã bị ẩn. (Tốt)")

def check_common_files(base_url):
    """Kiểm tra sự tồn tại của các file nhạy cảm hoặc cấu hình phổ biến."""
    print("\n--- Kiểm tra Các File Phổ biến/Nhạy cảm ---")
    common_files = [
        "robots.txt",
        ".env",
        ".git/config", # Nguy hiểm nếu lộ
        "config.php.bak",
        "wp-config.php", # WordPress
        "configuration.php", # Joomla
        "settings.php", # Drupal
        "admin/", # Thư mục quản trị phổ biến
        "phpinfo.php"
    ]
    found_sensitive = False
    for file_path in common_files:
        test_url = f"{base_url.rstrip('/')}/{file_path}"
        try:
            response = requests.get(test_url, timeout=5, allow_redirects=False) # Không theo dõi chuyển hướng
            if response.status_code == 200:
                 # Kiểm tra thêm nội dung hoặc kích thước để tránh báo động giả
                 if len(response.content) > 50 or ".git" in file_path or ".env" in file_path : # Heuristic đơn giản
                    print(f"[-] Cảnh báo: Tìm thấy file/thư mục có thể nhạy cảm tại: {test_url} (Status: {response.status_code})")
                    found_sensitive = True
            # Bạn có thể muốn kiểm tra các mã trạng thái khác (ví dụ: 403 Forbidden cũng có nghĩa là nó tồn tại)
            # elif response.status_code == 403:
            #    print(f"[*] File/thư mục có thể tồn tại nhưng bị cấm truy cập: {test_url} (Status: {response.status_code})")

        except requests.exceptions.Timeout:
            print(f"[*] Hết thời gian khi kiểm tra: {test_url}")
        except requests.exceptions.RequestException:
            # Bỏ qua lỗi kết nối hoặc các lỗi khác ở đây để script không bị dừng
            pass # print(f"[*] Lỗi khi kiểm tra {test_url}: {e}")

    if not found_sensitive:
        print("[+] Không tìm thấy file/thư mục nhạy cảm phổ biến nào có thể truy cập trực tiếp.")


def analyze_website(target_url):
    """Thực hiện các bước phân tích cơ bản."""
    print(f"=== Bắt đầu phân tích cơ bản cho: {target_url} ===")

    # 0. Chuẩn hóa URL và kiểm tra HTTPS ban đầu
    if not target_url.startswith(('http://', 'https://')):
        target_url = 'http://' + target_url # Mặc định thử HTTP trước

    updated_url, https_ok = check_https(target_url)
    target_url = updated_url # Sử dụng URL đã được cập nhật (có thể là HTTPS)

    # 1. Gửi yêu cầu GET để lấy headers và content
    headers = {'User-Agent': 'SimpleSecurityScanner/1.0'} # Giả lập user agent
    try:
        response = requests.get(target_url, headers=headers, timeout=10, allow_redirects=True)
        response.raise_for_status() # Báo lỗi nếu status code là 4xx hoặc 5xx
        print(f"\n[+] Kết nối thành công tới {response.url} (Status: {response.status_code})")

        # 2. Kiểm tra Security Headers
        check_security_headers(response.headers)

        # 3. Kiểm tra tiết lộ thông tin Server
        check_server_info(response.headers)

        # 4. Kiểm tra các file phổ biến (dựa trên URL cuối cùng sau chuyển hướng)
        parsed_final_url = urlparse(response.url)
        base_final_url = f"{parsed_final_url.scheme}://{parsed_final_url.netloc}"
        check_common_files(base_final_url)

        # 5. Phân tích HTML cơ bản (Ví dụ: tìm phiên bản phần mềm nếu có)
        # Đây là ví dụ rất đơn giản, thực tế cần phức tạp hơn
        print("\n--- Phân tích HTML cơ bản ---")
        soup = BeautifulSoup(response.content, 'html.parser')
        # Tìm thẻ meta generator (phổ biến trong CMS)
        generator_tag = soup.find('meta', attrs={'name': 'generator'})
        if generator_tag and generator_tag.get('content'):
            print(f"[*] Phát hiện thẻ Meta Generator: {generator_tag.get('content')}")
            print("    => Thông tin này có thể giúp kẻ tấn công xác định phiên bản phần mềm để tìm lỗ hổng đã biết.")
        else:
             print("[+] Không tìm thấy thẻ meta generator phổ biến.")

        # Có thể thêm phân tích khác: tìm link tới file JS và check phiên bản thư viện,...

    except requests.exceptions.Timeout:
        print(f"\n[-] Lỗi: Hết thời gian chờ khi kết nối tới {target_url}")
    except requests.exceptions.SSLError as e:
         print(f"\n[-] Lỗi SSL nghiêm trọng khi kết nối tới {target_url}: {e}")
    except requests.exceptions.RequestException as e:
        print(f"\n[-] Lỗi Request: Không thể kết nối hoặc lấy dữ liệu từ {target_url}. Lỗi: {e}")
    except Exception as e:
         print(f"\n[-] Lỗi không xác định: {e}")

    print(f"\n=== Phân tích cơ bản hoàn tất cho: {target_url} ===")


# --- Chạy Phân tích ---
if __name__ == "__main__":
    # Thay thế bằng URL bạn muốn kiểm tra (VÀ CÓ QUYỀN KIỂM TRA)
    # website_to_check = "https://your-website-you-own.com"
    website_to_check = "https://cryptohack.org/challenges/general/" # Ví dụ với trang web lớn (chỉ kiểm tra thông tin công khai)
    # website_to_check = "http://testphp.vulnweb.com/" # Trang web cố tình có lỗ hổng để test (nhưng vẫn cần cẩn thận)

    analyze_website(website_to_check)