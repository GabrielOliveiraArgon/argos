#!/bin/bash
# Publishes a signed ARGOS version. The firewalls install it by themselves.
#
#   packaging/release.sh key                 once: creates the signing key and puts its public half in the repository
#   packaging/release.sh 0.2.0 [NOTES.md]    publishes the version: asks first, then commit, tag, push and GitHub release
#   packaging/release.sh build 0.2.0 DIR     only builds and signs what is committed, publishes nothing
#
# ARGOS_RELEASE_KEY: the private key (default ~/.config/argos/release_key). It never goes to GitHub.
set -euo pipefail

REPO=GabrielOliveiraArgon/argos
KEY=${ARGOS_RELEASE_KEY:-$HOME/.config/argos/release_key}
cd "$(dirname "$0")/.."
SIGNERS=packaging/update/allowed_signers
INIT=argos/__init__.py

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mErro:\033[0m %s\n' "$*" >&2; exit 1; }
inside() { sed -n 's/^__version__ = "\(.*\)"$/\1/p'; }

new_key() {
    [ ! -e "$KEY" ] || die "Já existe uma chave em $KEY. Nada foi alterado."
    mkdir -p "$(dirname "$KEY")"
    chmod 700 "$(dirname "$KEY")"
    say "Crie uma senha para a chave. Ela será pedida a cada versão publicada."
    ssh-keygen -q -t ed25519 -C argos-release -f "$KEY"
    echo "argos namespaces=\"argos-release\" $(cut -d' ' -f1,2 "$KEY.pub")" >>"$SIGNERS"
    say "Chave criada em $KEY"
    echo "Guarde uma cópia desse arquivo e a senha fora deste computador, em um pen drive ou cofre de senhas."
    echo "Sem a chave, os firewalls já instalados não aceitam mais nenhuma atualização."
    echo "Agora faça commit de $SIGNERS antes de instalar o ARGOS nos cartórios."
}

build() { # version dir
    local tar=$2/argos-$1.tar.gz
    [ -r "$KEY" ] || die "Não encontrei a chave $KEY. Para criar: packaging/release.sh key"
    [ "$(git show "HEAD:$INIT" | inside)" = "$1" ] || die "$INIT não está na versão $1."
    rm -f "$tar" "$tar.sig"
    git archive --format=tar.gz --prefix="argos-$1/" -o "$tar" HEAD
    [ "$(stat -c %s "$tar")" -le $((10 << 20)) ] || die "O pacote passou de 10 MB, e os firewalls recusam."
    # The updater refuses anything but plain files and directories.
    if tar -tvzf "$tar" | grep -qv '^[-d]'; then die "Há links ou arquivos especiais no repositório."; fi
    ssh-keygen -q -Y sign -f "$KEY" -n argos-release "$tar"
    # With the committed list, the one the firewalls will have.
    ssh-keygen -q -Y verify -f <(git show "HEAD:$SIGNERS") -I argos -n argos-release -s "$tar.sig" <"$tar" >/dev/null ||
        die "A chave $KEY não é a que está em $SIGNERS. Os firewalls recusariam esta versão."
}

publish() { # version notes
    local version=$1 notes=${2:-} current last out answer
    command -v gh >/dev/null || die "Falta o programa gh (GitHub CLI)."
    [ -z "$notes" ] || [ -r "$notes" ] || die "Não encontrei $notes."
    [ "$(git branch --show-current)" = main ] || die "Publique a partir da branch main."
    [ -z "$(git status --porcelain)" ] || die "Há mudanças sem commit."
    [ -r "$KEY" ] || die "Não encontrei a chave $KEY. Para criar: packaging/release.sh key"
    git fetch -q origin main --tags
    git merge-base --is-ancestor origin/main HEAD || die "O GitHub tem commits que não estão aqui. Rode git pull."
    current=$(inside <"$INIT")
    last=$(git tag -l 'v[0-9]*' | sed 's/^v//' | { grep -vxF "$version" || true; } | sort -V | tail -1)
    if gh release view "v$version" -R "$REPO" >/dev/null 2>&1; then die "A versão $version já foi publicada."; fi
    [ "$(printf '%s\n' "$last" "$version" | sort -V | tail -1)" = "$version" ] || die "A última versão é a $last. Use um número maior."

    say "Versão $version (a atual é a $current), com estes commits:"
    git --no-pager log --oneline -20 ${last:+"v$last.."}
    echo "Os firewalls com atualização automática vão instalar esta versão sozinhos."
    read -rp "Publicar? Digite sim: " answer
    [ "$answer" = sim ] || die "Nada foi publicado."

    if [ "$current" != "$version" ]; then            # equal when a first try stopped half way
        sed -i "s/^__version__ = \".*\"$/__version__ = \"$version\"/" "$INIT"
        git commit -qm "Versão $version" "$INIT"
    fi
    out=$(mktemp -d)
    trap "rm -rf '$out'" EXIT
    build "$version" "$out"
    if [ -z "$notes" ]; then
        notes=$out/notes
        git log --no-merges --format='- %s' ${last:+"v$last.."} | grep -v '^- Versão ' >"$notes" || true
    fi
    git tag -f "v$version" >/dev/null
    git push -q --atomic origin main "v$version"
    gh release create "v$version" "$out/argos-$version.tar.gz" "$out/argos-$version.tar.gz.sig" \
        -R "$REPO" --verify-tag --latest --title "ARGOS $version" --notes-file "$notes"
    say "Versão $version publicada."
}

number='^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$'
case ${1:-} in
    key) new_key ;;
    build) [[ ${2:-} =~ $number && -d ${3:-} ]] || die "Uso: packaging/release.sh build 0.2.0 PASTA"; build "$2" "$(realpath "$3")" ;;
    *) [[ ${1:-} =~ $number ]] || die "Uso: packaging/release.sh 0.2.0 [NOTAS.md], ou key, ou build"; publish "$@" ;;
esac
