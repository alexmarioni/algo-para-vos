/* Cifrado del instalador: AES-256-GCM con la clave sacada de la contraseña (PBKDF2-SHA256, 600.000 vueltas).
 * Archivo cifrado = "TFG1" + sal (16) + iv (12) + datos cifrados con su sello.
 * El mismo código lo usa la página (para descifrar) y tools/cifrar_instalador.js (para cifrar).
 * Si cambiás algo acá, hay que volver a cifrar el instalador. */
(function (root) {
  "use strict";
  const MAGIA = [0x54, 0x46, 0x47, 0x31]; // "TFG1"
  const VUELTAS = 600000;
  const subtle = (root.crypto || require("node:crypto").webcrypto).subtle;
  const getRandom = (n) => (root.crypto || require("node:crypto").webcrypto).getRandomValues(new Uint8Array(n));

  /** La contraseña se compara sin mayúsculas, tildes, espacios ni símbolos, y sin ceros a la izquierda en los números:
   *  "Nilo 03/12/2020" y "nilo3122020" son la misma. */
  function normalizar(texto) {
    return String(texto)
      .normalize("NFD").replace(/[̀-ͯ]/g, "")
      .toLowerCase()
      .replace(/\d+/g, (n) => n.replace(/^0+(?=\d)/, ""))
      .replace(/[^a-z0-9]/g, "");
  }

  async function clave(contrasena, sal) {
    const base = await subtle.importKey("raw", new TextEncoder().encode(normalizar(contrasena)), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "PBKDF2", salt: sal, iterations: VUELTAS, hash: "SHA-256" }, base,
      { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  async function cifrar(bytes, contrasena) {
    const sal = getRandom(16), iv = getRandom(12);
    const datos = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, await clave(contrasena, sal), bytes));
    const salida = new Uint8Array(4 + 16 + 12 + datos.length);
    salida.set(MAGIA, 0); salida.set(sal, 4); salida.set(iv, 20); salida.set(datos, 32);
    return salida;
  }

  /** Devuelve los bytes del instalador, o null si la contraseña no es. */
  async function descifrar(archivo, contrasena) {
    if (archivo.length < 48 || MAGIA.some((b, i) => archivo[i] !== b)) throw new Error("archivo-invalido");
    const sal = archivo.subarray(4, 20), iv = archivo.subarray(20, 32);
    try {
      return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv }, await clave(contrasena, sal), archivo.subarray(32)));
    } catch (e) {
      return null;
    }
  }

  const api = { normalizar, cifrar, descifrar };
  root.Descifrar = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
