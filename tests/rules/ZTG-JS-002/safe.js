import DOMPurify from "dompurify";

const params = new URLSearchParams(location.search);
document.getElementById("greeting").textContent = `Hello ${params.get("name")}`;
document.getElementById("box").innerHTML = "<p>Loading...</p>";
document.getElementById("post").innerHTML = DOMPurify.sanitize(html);
