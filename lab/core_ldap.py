"""Runs inside the VM: argos.auth.directory_role against a real slapd, over LDAPS and StartTLS."""
import subprocess
import sys

sys.path.insert(0, "/opt/argos")
from argos.auth import Denied, directory_role
from argos.model import Ldap

sh = lambda cmd, text=None: subprocess.run(["bash", "-ec", cmd], input=text, text=True, check=True, stdout=subprocess.DEVNULL)
sh("""cd /etc/ldap
openssl req -x509 -newkey rsa:2048 -nodes -days 9 -subj '/CN=Lab CA' -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out /usr/local/share/ca-certificates/lab.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=ldap.lab -keyout srv.key -out srv.csr 2>/dev/null
printf 'subjectAltName=DNS:ldap.lab\\nauthorityKeyIdentifier=keyid\\n' > ext
openssl x509 -req -in srv.csr -CA /usr/local/share/ca-certificates/lab.crt -CAkey ca.key -CAcreateserial -days 9 -extfile ext -out srv.crt 2>/dev/null
chown openldap srv.key; update-ca-certificates >/dev/null 2>&1
grep -q ldap.lab /etc/hosts || echo '127.0.0.1 ldap.lab other.lab' >> /etc/hosts
sed -i 's|^SLAPD_SERVICES=.*|SLAPD_SERVICES="ldap:/// ldapi:/// ldaps:///"|' /etc/default/slapd""")
sh("ldapmodify -Q -Y EXTERNAL -H ldapi:///", """dn: cn=config
changetype: modify
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/srv.key
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/srv.crt
""")
sh("systemctl restart slapd")
person = lambda n: f"dn: uid={n},dc=lab\nobjectClass: inetOrgPerson\ncn: {n}\nsn: {n}\nuserPassword: senha-{n}\n\n"
sh("ldapadd -x -D cn=admin,dc=lab -w labpass", "".join(map(person, ("maria", "joao", "ana"))) +
   "dn: cn=chefes,dc=lab\nobjectClass: groupOfNames\ncn: chefes\nmember: uid=maria,dc=lab\n\n"
   "dn: cn=leitura,dc=lab\nobjectClass: posixGroup\ncn: leitura\ngidNumber: 5000\nmemberUid: joao\n")


def ask(user, password, **kw):
    base = dict(server="ldap.lab", port=636, base_dn="dc=lab", bind_dn="cn=admin,dc=lab", bind_password="labpass",
                admin_group="cn=chefes,dc=lab", viewer_group="cn=leitura,dc=lab")
    try:
        return directory_role(Ldap(**{**base, **kw}), user, password)
    except Denied as e:
        return e.code


bad = 0
for what, got, want in [
    ("LDAPS admin", ask("maria", "senha-maria"), "admin"),
    ("StartTLS admin", ask("maria", "senha-maria", port=389), "admin"),
    ("viewer by memberUid", ask("joao", "senha-joao"), "viewer"),
    ("no group", ask("ana", "senha-ana"), None),
    ("wrong password", ask("maria", "errada"), None),
    ("unknown user", ask("ninguem", "x"), None),
    ("wildcard is escaped", ask("*", "senha-maria"), None),
    ("missing group", ask("maria", "senha-maria", admin_group="cn=nada,dc=lab"), None),
    ("wrong service password", ask("maria", "senha-maria", bind_password="x"), "directory_unavailable"),
    ("certificate of another name, LDAPS", ask("maria", "senha-maria", server="other.lab"), "directory_unavailable"),
    ("certificate of another name, StartTLS", ask("maria", "senha-maria", server="other.lab", port=389), "directory_unavailable"),
    ("server down", ask("maria", "senha-maria", port=3269), "directory_unavailable"),
]:
    print("PASS" if got == want else "FAIL", "directory:", what, "" if got == want else f"got {got!r}, want {want!r}")
    bad |= got != want
sys.exit(bad)
