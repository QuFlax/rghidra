// A short tour of the program:  rghidra FILE script examples/overview.rhai
let i = info();
print(`${i.name}: ${i.format}, ${i.bits}-bit, entry ${hex(i.entry)}`);

let fns = functions();
print(`${fns.len()} functions, ${strings().len()} strings, ${imports().len()} imports`);

fns.sort(|a, b| b.size - a.size);
print("largest functions:");
for f in fns.extract(0, 5) {
    print(`  ${hex(f.addr)}  ${f.size} bytes  ${f.name}`);
}

for c in classes() {
    print(`class ${c.name} ${c.bases}`);
}
