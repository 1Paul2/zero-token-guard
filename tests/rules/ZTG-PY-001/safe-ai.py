def answer(llm, conn, question):
    name = llm.invoke(f"Which product is this about? {question}").content
    return conn.execute("SELECT * FROM products WHERE name = ?", (name,)).fetchall()
