from sqlalchemy import text


def delete(session, item_id):
    session.execute(text("DELETE FROM items WHERE id = {}".format(item_id)))
    session.execute("UPDATE items SET seen = 1 WHERE id = %s" % item_id)
