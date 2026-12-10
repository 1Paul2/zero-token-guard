$.getJSON("/comments/1", (comment) => $("#comment").html(comment.text));
