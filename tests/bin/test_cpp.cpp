// Classes with virtual functions for the RTTI and vtable tests.
// Built without debug information and symbols:
//   cl /nologo /O1 /GR /MD test_cpp.cpp /Fe:test_cpp_msvc64.exe
//   g++ -O1 -s -static test_cpp.cpp -o test_cpp_gcc32.exe
#include <stdio.h>

namespace geo {

struct Shape {
    virtual int area() const = 0;
    virtual const char *name() const { return "shape"; }
    virtual void grow(int by) = 0;
};

struct Rect : Shape {
    int w, h;
    Rect(int w_, int h_) : w(w_), h(h_) {}
    int area() const override { return w * h; }
    const char *name() const override { return "rect"; }
    void grow(int by) override { w += by; h += by; }
};

struct Square : Rect {
    Square(int side) : Rect(side, side) {}
    const char *name() const override { return "square"; }
};

}  // namespace geo

struct Named {
    virtual int id() const { return 7; }
};

struct Tagged : geo::Square, Named {
    Tagged() : geo::Square(3) {}
    int id() const override { return 42; }
};

int main(int argc, char **argv) {
    geo::Shape *shapes[3] = {new geo::Rect(argc, 4), new geo::Square(argc + 1), new Tagged()};
    Named *named = static_cast<Tagged *>(shapes[2]);
    int total = 0;
    for (auto *s : shapes) {
        s->grow(1);
        printf("%s %d\n", s->name(), s->area());
        total += s->area();
    }
    printf("%d %d %s\n", total, named->id(), argv[0]);
    return 0;
}
