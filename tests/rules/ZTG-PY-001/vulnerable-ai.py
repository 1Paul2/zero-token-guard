def answer(llm, conn, question):
    sql = llm.invoke(f"Write the SQL query for: {question}").content
    return conn.execute(sql).fetchall()
