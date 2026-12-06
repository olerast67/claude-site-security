const tg = window.Telegram.WebApp;
tg.ready();
document.getElementById("connect").addEventListener("click", async () => {
  const port = await navigator.serial.requestPort();
  await port.open({ baudRate: 115200 });
});
