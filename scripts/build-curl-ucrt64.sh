#!/usr/bin/env bash
set -euo pipefail

# 在当前 UCRT64 环境中手动构建静态 curl，复用原生包，不下载或安装依赖。
if [[ ${MSYSTEM:-} != UCRT64 ]]; then
    echo '请在 MSYS2 UCRT64 终端执行。' >&2
    exit 1
fi
dnslab_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
dnslab_curl_source=${1:?用法：bash scripts/build-curl-ucrt64.sh curl源码目录}
dnslab_cares_library="$(pkg-config --variable=libdir libcares)/libcares.a"
dnslab_nghttp2_library="$(pkg-config --variable=libdir libnghttp2)/libnghttp2.a"
for dnslab_archive in "$dnslab_cares_library" "$dnslab_nghttp2_library"; do
    if [[ ! -f "$dnslab_archive" ]]; then
        echo "缺少静态库：$dnslab_archive；请准备 UCRT64 c-ares、nghttp2 开发包。" >&2
        exit 1
    fi
done
cmake --fresh -S "$dnslab_curl_source" -B "$dnslab_root/build-deps/curl-static-build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=gcc \
    -DCMAKE_INSTALL_PREFIX="$dnslab_root/build-deps/curl-ucrt64-static" \
    -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF \
    -DCURL_USE_SCHANNEL=ON -DCURL_USE_OPENSSL=OFF -DENABLE_UNICODE=ON \
    -DENABLE_ARES=ON -DCARES_USE_STATIC_LIBS=ON -DCARES_LIBRARY="$dnslab_cares_library" \
    -DUSE_NGHTTP2=ON -DNGHTTP2_USE_STATIC_LIBS=ON -DNGHTTP2_LIBRARY="$dnslab_nghttp2_library" \
    -DCURL_USE_PKGCONFIG=OFF -DCURL_USE_CMAKECONFIG=OFF \
    -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF -DUSE_LIBIDN2=OFF \
    -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF -DCURL_DISABLE_LDAP=ON -DCURL_DISABLE_LDAPS=ON
cmake --build "$dnslab_root/build-deps/curl-static-build" --parallel 4
cmake --install "$dnslab_root/build-deps/curl-static-build"
