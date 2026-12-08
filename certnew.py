import http.client
import json
import urllib.error
import urllib.request

MAX_RESPONSE = 1024 * 1024

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def certnew_request(path, token, payload=None, key=None):
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    data = None
    if payload is not None:
        headers.update({"Content-Type": "application/json", "Idempotency-Key": key})
        data = json.dumps(payload).encode()
    try:
        request = urllib.request.Request("https://certnew.com/api/v1" + path, data=data, headers=headers)
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
            raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError()
        return json.loads(raw)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"CertNew trả HTTP {exc.code}. Kiểm tra ví và quyền API.") from None
    except (OSError, ValueError, http.client.HTTPException):
        raise RuntimeError("Không đọc được phản hồi CertNew. Dùng lại mã yêu cầu khi thử lại.") from None


