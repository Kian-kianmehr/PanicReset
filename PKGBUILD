pkgname=panicreset
pkgver=0.1.0
pkgrel=2
pkgdesc="Emergency authentication utility for Linux"
arch=('any')
url="https://github.com/Kian-kianmehr/PanicReset"
license=('MIT')

depends=('python>=3.12' 'python-argon2-cffi')
makedepends=(
    'python-build'
    'python-installer'
    'python-setuptools'
    'python-wheel'
)
checkdepends=('python-pytest')

source=("$pkgname-$pkgver.tar.gz::https://github.com/Kian-kianmehr/PanicReset/archive/refs/tags/v${pkgver}.tar.gz")
sha256sums=('1e0027929ad0f24953e36afecdb5571e5d37d751cea7c97f6943c0605e3606bc')

build() {
    cd "$srcdir/PanicReset-$pkgver"
    /usr/bin/python -m build --wheel --no-isolation
}

check() {
    cd "$srcdir/PanicReset-$pkgver"
    PYTHONPATH="$PWD/src" /usr/bin/python -m pytest -v
}

package() {
    cd "$srcdir/PanicReset-$pkgver"

    /usr/bin/python -m installer \
        --destdir="$pkgdir" \
        dist/*.whl

    install -Dm644 LICENSE \
        "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}