Name: sqlo
Version: 4.0.0
Release: 1
Summary: SQLOrchestra - SQL injection orchestrator
License: MIT
BuildArch: noarch
Requires: python3, nmap, curl, wget

%description
SQLOrchestra (SQLO): SQLi orchestration suite with own detection engine,
sqlmap/ghauri/sqlninja backends, tamper generation, payload libraries,
CVE matching, hash-cracking pipeline and HTML reporting. Installs the
"sqlo" command (CLI + GUI).

%prep
# tarball собирается build_rpm.sh из корня репозитория

%install
mkdir -p %{buildroot}/opt/sqlo %{buildroot}/usr/bin
cp -r ../sqlo ../bin ../tools ../scripts ../db_matrix.py ../models.py ../sqli_orchestrator.py %{buildroot}/opt/sqlo/
cat > %{buildroot}/usr/bin/sqlo <<'EOF'
#!/bin/bash
exec python3 /opt/sqlo/bin/sqlo_cli.py "$@"
EOF
chmod 755 %{buildroot}/usr/bin/sqlo

%files
/opt/sqlo
/usr/bin/sqlo

%changelog
* Mon Nov 30 2026 SQLOrchestra - 4.0.0-1
- Initial packaged release
