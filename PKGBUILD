pkgname=panicreset
pkgver=0.1.0
pkgrel=1
pkgdesc="Emergency authentication and data protection utility for Linux"
arch=('any')
url="https://github.com/Kian-kianmehr/PanicReset"
license=('MIT')
depends=('python>=3.12' 'python-argon2-cffi')
makedepends=('python-setuptools')
checkdepends=('python-pytest')
source=("$pkgname-$pkgver.tar.gz")
sha256sums=('SKIP')

build() {
    cd "$srcdir/$pkgname-$pkgver"
    python -m build --wheel --no-isolation
}

check() {
    cd "$srcdir/$pkgname-$pkgver"
    pytest -v
}

package() {
    cd "$srcdir/$pkgname-$pkgver"

    python -m installer \
        --destdir="$pkgdir" \
        dist/*.whl

    install -Dm644 LICENSE \
        "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
