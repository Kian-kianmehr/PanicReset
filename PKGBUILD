pkgname=panicreset
pkgver=0.1.1
pkgrel=1
pkgdesc="Local password configuration utility for Linux"
arch=('any')
url="https://github.com/Kian-kianmehr/PanicReset"
license=('MIT')
depends=('python>=3.12' 'python-argon2-cffi')
makedepends=('git' 'python-build' 'python-installer' 'python-setuptools' 'python-wheel')
checkdepends=('python-pytest')
source=("git+https://github.com/Kian-kianmehr/PanicReset.git#branch=fix/package-layout-v0.1.1")
sha256sums=('SKIP')

build() {
    cd "$srcdir/PanicReset"
    /usr/bin/python -m build --wheel --no-isolation
}

check() {
    cd "$srcdir/PanicReset"
    PYTHONPATH="$PWD/src" /usr/bin/python -m pytest -v
}

package() {
    cd "$srcdir/PanicReset"
    /usr/bin/python -m installer --destdir="$pkgdir" dist/*.whl
    install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
