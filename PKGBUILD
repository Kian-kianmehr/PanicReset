pkgname=panicreset
pkgver=0.2.0
pkgrel=1
pkgdesc="Local duress-credential and encrypted-data protection primitives"
arch=('any')
url="https://github.com/Kian-kianmehr/PanicReset"
license=('MIT')

depends=('python>=3.12' 'python-argon2-cffi' 'python-cryptography')
makedepends=('git' 'python-build' 'python-installer' 'python-setuptools' 'python-wheel')
checkdepends=('python-pytest')

# Pin the exact upstream source commit used for 0.2.0; do not build from moving master.
_commit='e1bf4f9affbf615e446f1a730899be499c1e321e'
source=("git+https://github.com/Kian-kianmehr/PanicReset.git#commit=${_commit}")
sha256sums=('SKIP')

prepare() {
    git -C "$srcdir/PanicReset" clean -dfx
}

build() {
    cd "$srcdir/PanicReset"
    /usr/bin/python -m build --wheel --no-isolation
}

check() {
    cd "$srcdir/PanicReset"
    PYTHONPATH="$PWD/src" /usr/bin/python -m pytest -q
}

package() {
    cd "$srcdir/PanicReset"
    /usr/bin/python -m installer --destdir="$pkgdir" dist/*.whl
    install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
