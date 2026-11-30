# ==============================================================================
# OWASP Sentinel - Unified Kali Linux MCP & Pentesting Container
# ==============================================================================
# Base Repo #1: https://github.com/zebbern/zebbern-kali-mcp
# Additional GitHub repos / tools are merged cleanly in layered sections below.

FROM ghcr.io/zebbern/zebbern-kali-mcp:latest

ENV DEBIAN_FRONTEND=noninteractive

# ------------------------------------------------------------------------------
# Repo #2 Additions: https://github.com/k3nn3dy-ai/kali-mcp
# Unique tools not present in Repo #1 (skipping duplicates like nmap, sqlmap,
# nikto, gobuster, dirb, hydra, amass, subfinder, httpx, waybackurls, metasploit)
# ------------------------------------------------------------------------------
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    whois \
    testssl.sh \
    gospider \
    nfs-common \
    hashid \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# ------------------------------------------------------------------------------
# Full 72/72 Arsenal Completion: Network, Web, Auth, RE, Cloud, Forensics, OSINT
# ------------------------------------------------------------------------------
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    rustscan \
    autorecon \
    dnsenum \
    theharvester \
    enum4linux-ng \
    feroxbuster \
    dirsearch \
    whatweb \
    wafw00f \
    medusa \
    patator \
    smbmap \
    ghidra \
    sleuthkit \
    autopsy \
    spiderfoot \
    sherlock \
    trivy \
    python3-shodan \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Go-based OSINT/Bug Bounty & Exploitation tools + symlink existing Go/pipx binaries into /usr/local/bin
RUN go install github.com/haccer/subjack@latest && \
    go install github.com/lc/gau/v2/cmd/gau@latest && \
    go install github.com/jaeles-project/jaeles@latest && \
    go install github.com/hahwul/dalfox/v2@latest && \
    go clean -cache -modcache && \
    for b in /root/go/bin/* /root/.local/bin/*; do \
        [ -e "$b" ] && ln -sf "$b" "/usr/local/bin/$(basename "$b")"; \
    done

# Top Exploitation Tools (commix, wpscan, whatweb via apt; nosqlmap via GitHub since it is not in kali-rolling apt)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    commix \
    wpscan \
    whatweb \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* && \
    ln -sf /usr/bin/commix /usr/local/bin/commix && \
    git clone --depth 1 https://github.com/codingo/NoSQLMap.git /opt/nosqlmap && \
    printf '#!/bin/sh\nexec python3 /opt/nosqlmap/nosqlmap.py "$@"\n' > /usr/local/bin/nosqlmap && \
    chmod +x /usr/local/bin/nosqlmap

# Cloud, Container, Censys & NoSQLMap Python 3.12 isolated environments via uv
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh && \
    UV_TOOL_BIN_DIR=/usr/local/bin uv tool install --python 3.12 prowler && \
    UV_TOOL_BIN_DIR=/usr/local/bin uv tool install --python 3.12 scoutsuite && \
    UV_TOOL_BIN_DIR=/usr/local/bin uv tool install --python 3.12 checkov && \
    UV_TOOL_BIN_DIR=/usr/local/bin uv tool install --python 3.12 kube-hunter && \
    UV_TOOL_BIN_DIR=/usr/local/bin uv tool install --python 3.12 censys && \
    /root/.local/share/uv/python/cpython-3.12*/bin/2to3 -w -n /opt/nosqlmap && \
    uv venv --python 3.12 /opt/nosqlmap/.venv && \
    uv pip install --python /opt/nosqlmap/.venv/bin/python CouchDB httplib2 ipcalc pbkdf2 pymongo requests six && \
    printf '#!/bin/sh\nexec /opt/nosqlmap/.venv/bin/python /opt/nosqlmap/nosqlmap.py "$@"\n' > /usr/local/bin/nosqlmap && \
    chmod +x /usr/local/bin/nosqlmap && \
    uv cache clean

# kube-bench & docker-bench-security (+ docker-cli for Docker Bench daemon checks)
RUN apt-get update && \
    apt-get install -y --no-install-recommends docker-cli && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* && \
    curl -fsSL -o /tmp/kube-bench.deb \
        https://github.com/aquasecurity/kube-bench/releases/download/v0.16.0/kube-bench_0.16.0_linux_amd64.deb && \
    dpkg -i /tmp/kube-bench.deb && \
    rm -f /tmp/kube-bench.deb && \
    git clone --depth 1 https://github.com/docker/docker-bench-security.git /opt/docker-bench-security && \
    chmod +x /opt/docker-bench-security/docker-bench-security.sh && \
    sed -i 's|^LIBEXEC="\."|LIBEXEC="/opt/docker-bench-security"|' /opt/docker-bench-security/docker-bench-security.sh && \
    printf '#!/bin/sh\nif [ "$1" = "-h" ] || [ "$1" = "--help" ]; then\n  sed -n "/^usage ()/,/^EOF$/p" /opt/docker-bench-security/docker-bench-security.sh | sed "1d;2d;\$d"\n  exit 0\nfi\ncd /opt/docker-bench-security && exec bash docker-bench-security.sh "$@"\n' > /usr/local/bin/docker-bench-security && \
    chmod +x /usr/local/bin/docker-bench-security

# Compatibility symlinks + Python 3.14 configparser fix for jwt_tool
RUN ln -sf /usr/bin/testssl /usr/local/bin/testssl.sh && \
    ln -sf /usr/bin/nxc /usr/local/bin/crackmapexec && \
    ln -sf /usr/share/ghidra/support/analyzeHeadless /usr/local/bin/analyzeHeadless && \
    ln -sf /usr/share/dnsenum/dns.txt /usr/share/wordlists/dnsmap.txt && \
    python3 -c "p='/usr/local/bin/jwt_tool'; s=open(p).read().replace('allow_no_value=True', 'allow_no_value=True, delimiters=(\"=\",)'); s=s.replace(\"set this value to:\", \"set this value to\"); open(p,'w').write(s)" && \
    rm -rf /root/.jwt_tool

# Tool #77: XSRFProbe (Official Kali APT package — CSRF/XSRF Audit Toolkit)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    xsrfprobe \
    wapiti \
    sslyze \
    gitleaks \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Official Assetnote DNS wordlist for active Amass subdomain brute-forcing (sanitized & deduplicated)
RUN set -eu; \
    mkdir -p /usr/share/wordlists/dns /root/.config/amass; \
    curl -fsSL -A "Mozilla/5.0" "https://wordlists-cdn.assetnote.io/data/manual/2m-subdomains.txt" -o /tmp/raw_assetnote_dns.txt; \
    python3 -c 'import os, re; vr=re.compile(r"^[a-z0-9](?:[a-z0-9\-_]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-_]{0,61}[a-z0-9])?)*$"); seen=set(); out=open("/usr/share/wordlists/dns/assetnote-dns.txt","w",encoding="utf-8"); [out.write(w+"\n") for line in open("/tmp/raw_assetnote_dns.txt",encoding="utf-8",errors="ignore") for w in [line.strip().lower().strip(".")] if w and len(w)<=253 and vr.match(w) and not (w in seen or seen.add(w))]; out.close(); os.remove("/tmp/raw_assetnote_dns.txt")'; \
    if [ -f /root/.config/amass/config.yaml ] && ! grep -q "maximum_dns_queries" /root/.config/amass/config.yaml; then \
      sed -i 's/^options:/options:\n  maximum_dns_queries: 250/' /root/.config/amass/config.yaml; \
    fi

# Tools #78-#90 Expansion (13 verified tools: GitHub official releases + isolated uv Python 3.12 envs)
RUN set -eu; \
    TMP=$(mktemp -d); trap "rm -rf $TMP" EXIT; \
    curl -fsSL "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz" -o "$TMP/grype.tar.gz"; \
    tar -xzf "$TMP/grype.tar.gz" -C "$TMP" grype; \
    install -m 0755 "$TMP/grype" /usr/local/bin/grype; \
    curl -fsSL "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64" -o /usr/local/bin/osv-scanner; \
    chmod 0755 /usr/local/bin/osv-scanner; \
    curl -fsSL "https://github.com/BishopFox/cloudfox/releases/download/v2.0.5/cloudfox-linux-amd64.zip" -o "$TMP/cloudfox.zip"; \
    python3 -c "import zipfile; zipfile.ZipFile('$TMP/cloudfox.zip').extractall('$TMP/cf')"; \
    CF_BIN=$(find "$TMP/cf" -type f -name cloudfox | head -n 1); \
    install -m 0755 "$CF_BIN" /usr/local/bin/cloudfox; \
    curl -fsSL "https://github.com/kubescape/kubescape/releases/download/v4.0.21/kubescape_4.0.21_linux_amd64" -o /usr/local/bin/kubescape; \
    chmod 0755 /usr/local/bin/kubescape; \
    curl -fsSL "https://github.com/assetnote/kiterunner/releases/download/v1.0.2/kiterunner_1.0.2_linux_amd64.tar.gz" -o "$TMP/kr.tar.gz"; \
    tar -xzf "$TMP/kr.tar.gz" -C "$TMP"; \
    KR_BIN=$(find "$TMP" -maxdepth 2 -type f -name kr | head -n 1); \
    install -m 0755 "$KR_BIN" /usr/local/bin/kr; \
    ln -sf /usr/local/bin/kr /usr/local/bin/kiterunner

RUN set -eu; \
    uv tool install --python 3.12 semgrep==1.187.0; \
    uv tool install --python 3.12 schemathesis==4.34.4; \
    uv tool install --python 3.12 inql==4.0.5; \
    uv tool install --python 3.12 --with "setuptools<81" shodan; \
    for t in semgrep pysemgrep schemathesis st inql shodan; do \
      [ -e "/root/.local/bin/$t" ] && ln -sf "/root/.local/bin/$t" "/usr/local/bin/$t"; \
    done; \
    git clone --depth 1 https://github.com/swisskyrepo/SSRFmap.git /opt/ssrfmap; \
    UV_PROJECT_ENVIRONMENT=/opt/ssrfmap/.venv uv sync --frozen --no-install-project --python 3.12 --directory /opt/ssrfmap; \
    printf '#!/bin/sh\ncd /opt/ssrfmap && exec /opt/ssrfmap/.venv/bin/python /opt/ssrfmap/ssrfmap.py "$@"\n' > /usr/local/bin/ssrfmap; \
    chmod +x /usr/local/bin/ssrfmap; \
    git clone --depth 1 https://github.com/dolevf/graphql-cop.git /opt/graphql-cop; \
    uv venv --python 3.12 /opt/graphql-cop/.venv; \
    uv pip install --python /opt/graphql-cop/.venv/bin/python -r /opt/graphql-cop/requirements.txt; \
    printf '#!/bin/sh\ncd /opt/graphql-cop && exec /opt/graphql-cop/.venv/bin/python /opt/graphql-cop/graphql-cop.py "$@"\n' > /usr/local/bin/graphql-cop; \
    chmod +x /usr/local/bin/graphql-cop

COPY amass-post.py /usr/local/bin/amass-post
RUN sed -i 's/\r$//' /usr/local/bin/amass-post && chmod 0755 /usr/local/bin/amass-post

# Ensure standard Go & pipx tool directories are always on PATH
ENV PATH="/usr/local/bin:/root/go/bin:/root/.local/bin:${PATH}"
