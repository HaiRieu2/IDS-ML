

from ids.alert.alert import alert_detect_brute_force


def detect_brute_force(sessions, rules, window_seconds=120):


    MAX_FAILED_LOGINS = rules.get("MAX_FAILED_LOGINS", 0)
    BRUTE_FORCE_REQUEST_RATE_THRESHOLD = rules.get("BRUTE_FORCE_REQUEST_RATE_THRESHOLD", 0)

    login_failed_count = 0
    failed_logins = {}  # src_ip -> so lan dang nhap that bai

    for session in sessions:
        http = session.get("http", {})

        if http.get("is_http") != True:
            continue

        network = session.get("network", {})
        src_ip = network.get("src_ip", "")

        for transaction in http.get("transactions", []):
            request = transaction.get("request", {})
            response = transaction.get("response", {})

            method = request.get("method", "")
            uri = request.get("uri", "")
            status_code = response.get("status_code", 0)

            # POST /login tra ve 401 (Unauthorized) -> 1 lan dang nhap that bai
            if method == "POST" and "/login" in uri and status_code == 401:
                login_failed_count += 1
                failed_logins[src_ip] = failed_logins.get(src_ip, 0) + 1

    for src_ip, count in failed_logins.items():
        if count > MAX_FAILED_LOGINS:
            evidence = f"IP {src_ip} co {count} lan dang nhap that bai (nguong cho phep: {MAX_FAILED_LOGINS})"
            alert_detect_brute_force(src_ip, evidence)
        if window_seconds > 0:
            failed_login_rate = count / window_seconds
            if failed_login_rate > BRUTE_FORCE_REQUEST_RATE_THRESHOLD:
                evidence = (
                    f"IP {src_ip} co toc do dang nhap that bai toan cuc = {failed_login_rate:.2f} "
                    f"lan/giay (nguong: {BRUTE_FORCE_REQUEST_RATE_THRESHOLD})"
                )
                alert_detect_brute_force(src_ip, evidence) 

    return