for (const entry of zip.getEntries()) {
  const target = path.resolve(folder, entry.entryName);
  if (!target.startsWith(path.resolve(folder) + path.sep)) continue;
  fs.writeFileSync(target, entry.getData());
}
