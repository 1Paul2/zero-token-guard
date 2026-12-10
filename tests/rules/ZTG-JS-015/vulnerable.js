for (const entry of zip.getEntries()) {
  fs.writeFileSync(path.join(folder, entry.entryName), entry.getData());
}
