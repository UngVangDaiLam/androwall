// Gửi tệp bằng XMLHttpRequest vì fetch không báo được phần trăm tải lên.
// Trả về {ok, status, data}; máy chủ trả nội dung không phải JSON hoặc mất kết nối thì ném lỗi.
function postFile(url, body, onProgress) {
    return new Promise(function (resolve, reject) {
        var xhr = new XMLHttpRequest();
        xhr.open('POST', url);
        xhr.upload.onprogress = function (e) {
            if (e.lengthComputable && e.total) onProgress(Math.min(100, Math.floor(e.loaded / e.total * 100)));
        };
        xhr.upload.onload = function () { onProgress(100); };
        xhr.onload = function () {
            var data;
            try { data = JSON.parse(xhr.responseText); } catch (e) { data = null; }
            if (!data || typeof data !== 'object') {
                reject(new Error(xhr.status === 413
                    ? 'Tệp vượt quá dung lượng máy chủ cho phép (mã 413).'
                    : 'Máy chủ trả về nội dung không đọc được (mã ' + xhr.status + ').'));
                return;
            }
            resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, data: data });
        };
        xhr.onerror = function () { reject(new Error('Mất kết nối tới máy chủ.')); };
        xhr.onabort = function () { reject(new Error('Lượt tải lên đã bị hủy.')); };
        xhr.send(body);
    });
}

// Vẽ phần trăm vào thanh .upbar; đủ 100% thì chuyển sang chờ máy chủ.
function paintUpload(host, percent, doneText) {
    if (!host) return;
    host.hidden = false;
    host.querySelector('.bar > span').style.width = percent + '%';
    host.querySelector('.bar').setAttribute('aria-valuenow', percent);
    host.querySelector('b').textContent = percent + '%';
    host.querySelector('span').textContent = percent < 100 ? 'Đang tải tệp lên' : doneText;
}
