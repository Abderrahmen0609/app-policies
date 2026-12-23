'use strict';
const card = document.querySelector('#sample');
const contact = ['BEGIN:VCARD', 'VERSION:3.0', 'N:Taylor;Alex;;;', 'FN:Alex Taylor',
  'ORG:Studio North', 'TITLE:Creative director', 'EMAIL:alex@example.com', 'END:VCARD', ''].join('\r\n');
const code = qrcode(0, 'M');
code.addData(contact);
code.make();
const qrImage = code.createDataURL(8,32);
document.querySelector('#sample-qr').src = qrImage;
document.querySelector('#full-qr').src = qrImage;
const zoom = document.querySelector('dialog');
document.querySelector('#enlarge').addEventListener('click', () => zoom.showModal());
document.querySelector('#close-qr').addEventListener('click', () => zoom.close());
const demos = [
  ['Team planning day', 'Room B', '09:00 Welcome coffee', '10:00 Planning workshop', '12:30 Team lunch'],
  ['Djerba Tech Forum', 'Expo Hall', '09:30 Registration', '10:00 Opening talk', '13:00 Lunch & networking'],
  ['Leila & Adam', 'Garden Terrace', '17:30 Welcome drinks', '18:00 Wedding ceremony', '20:00 Dinner & dancing'],
  ['Community garden day', 'Community garden', '10:00 Welcome', '10:30 Planting workshop', '12:00 Lunch together']
];
function onSelect(selector, update) {
  const buttons = document.querySelectorAll(selector);
  buttons.forEach((button, index) => {
    button.addEventListener('click', () => {
      buttons.forEach(other => other.setAttribute('aria-pressed',String(other === button)));
      update(index, button);
    });
  });
}
onSelect('.palette button', (_,button) => {card.className = 'sample ' + button.className;});
onSelect('.examples button', index => {
  const [title,place,...items] = demos[index];
  document.getElementById('day').textContent = 15 + index;
  document.getElementById('title').textContent = title;
  document.getElementById('venue').textContent = 'Djerba · ' + place;
  document.querySelectorAll('#agenda p').forEach((row,i) => {
    const name = document.createElement('b');
    name.textContent = items[i].slice(6);
    row.replaceChildren(items[i].slice(0,5),name);
  });
  document.querySelector('.eventtext a').href = 'events-demo.html#' + ['company','conference','wedding','custom'][index];
});
