const maxFileSize = (10 * 1024 * 1024);

function formatDate(options) { return new Intl.DateTimeFormat(navigator.language, options); }

function showTime(time, options, zone = true) {
    const newDate = zone ? new Date(time + 'UTC') : new Date(time);
    return formatDate(options).format(newDate);
}

function timestamp(options, zone = true) {
    let timeArr = Array.from(document.querySelectorAll('time'));
// Filter elements with no text with .trim() (ignoring whitespace)
    timeArr = Array.from(timeArr).filter(el => {
      return el.textContent.trim() === "";
    });
    timeArr.forEach((ele) => {
      ele.textContent = showTime(ele.dateTime, options, zone).replace(',', '');
    });
}

function setUTC() {
    const dt = new Date();
    Array.from(document.querySelectorAll('input[name="utcOffset"]')).forEach((ele) => {
        if (!ele.value) {ele.value = dt.getTimezoneOffset() / 60;}
    });
}

function hideDropdown(currentBtn) {
  Array.from(document.querySelectorAll('[data-toggle-btn]')).forEach((btn) => {
    if (btn !== currentBtn) {
      const menu = btn.parentElement.querySelector('[data-menu]:not(.hidden)');
      if (menu) menu.classList.add('hidden');
    }
  });
}

let currentSlide = 0;
let track;
let slides;

function updateSlide(target) {
  function changeSlide() {
      track.style.transform = `translateX(-${currentSlide * 100}%)`;
  }

  track = target.parentElement.querySelector('#carouselTrack');
  slides = track.children.length;
  currentSlide = (currentSlide + 1) % slides;
  changeSlide();
}

function lightbox() {
    const lightbox = document.createElement('div');
    const boxImg = document.createElement('img');
    const imgsAll = document.querySelectorAll('img:not([data-nav-img], [data-no-lightbox], dialog img, dialog *)');
    lightbox.id = 'lightbox';
    lightbox.classList.add('hidden', 'fixed', 'inset-0', 'z-50', 'bg-black/90', 'flex', 'items-center', 'justify-center', 'p-4', 'backdrop-blur-sm', 'transition-opacity', 'duration-300');
    document.body.appendChild(lightbox);
    boxImg.classList.add('max-w-full', 'max-h-[85vh]', 'object-contain', 'rounded-lg', 'shadow-2xl', 'select-none');
    lightbox.appendChild(boxImg);

    imgsAll.forEach(img => {
      img.addEventListener('dblclick', () => {
        boxImg.src = img.src;
        boxImg.alt = img.alt;
        lightbox.classList.remove('hidden');
    // Block background scrolling
        document.body.classList.add('overflow-hidden');
      });
    });

    function closeLightbox() {
      lightbox.classList.add('hidden');
      document.body.classList.remove('overflow-hidden');
      boxImg.src = '';
    }

    lightbox.addEventListener('click', (e) => {
      if (e.target === lightbox) closeLightbox();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeLightbox();
    });

// replace Spaces origin url with cdn url
    Array.from(document.querySelectorAll('img')).forEach((ele) => {
        if (ele.src.includes("niitii-spaces")) {
            ele.src = ele.src.replace("3.d", "3.cdn.d");
        }
    });
}

async function fetchPage(target, submitter, post = false) {
  let response;

  try {
    if (post == true) {
      const formData = new FormData(target);
// Filter out empty strings or empty files
      for (const [key, value] of Array.from(formData.entries())) {
        if (typeof value === 'string' && (value.trim() === '' || value.trim() === 'None' || value.trim() === 'none')) formData.delete(key);
        if (value instanceof File && value.size === 0) formData.delete(key);
      }

// FormData only adds <input>. <button> needs to append before submission
      if (submitter.hasAttribute('name')) {
          formData.append(submitter.name, submitter.value);
      }

      const url = target.action;
      response = await fetch(url, {
          method: 'POST',
          body: formData,
        }
      );
    }
    else {
      const url = (target.action) ? target.action : target.href;
      response = await fetch(url);
    }

    if (!response.ok) {
      throw new Error(`error Status: ${response.status}`);
    }

    const contentType = response.headers.get("content-type");

    if (contentType && contentType.includes("application/json")) {
      const data = await response.json();
      return data;
    } 
    else {
      const text = await response.text();
      const parser = new DOMParser();
      const newDoc = parser.parseFromString(text, 'text/html');
      return newDoc;
    }
  } catch (error) {
    console.error(error);
  }
}

function linkify(text) {
  if (!text) return "";

//  Sanitize text
  let escapedText = text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

// URLs starting with http://, https://, ft://
  const urlPattern = /(\b(https?|ftp):\/\/[-A-Z0-9+&@#\/%?=~_|!:,.;]*[-A-Z0-9+&@#\/%=~_|])/gim;
  escapedText = escapedText.replace(urlPattern, '<a href="$1" target="_blank" rel="noopener noreferrer" class="underline">$1</a>');

// URLs starting with "www."
  const wwwPattern = /(^|[^\/])(www\.[\S]+(\b|$))/gim;
  escapedText = escapedText.replace(wwwPattern, '$1<a href="http://$2" target="_blank" rel="noopener noreferrer" class="underline">$2</a>');

// Emails
  const emailPattern = /(([a-zA-Z0-9\-\_\.])+@[a-zA-Z\_]+?(\.[a-zA-Z]{2,6})+)/gim;
  escapedText = escapedText.replace(emailPattern, '<a href="mailto:$1" class="underline">$1</a>');

  return escapedText;
}


export { maxFileSize, showTime, timestamp, setUTC, hideDropdown, updateSlide, lightbox, fetchPage, linkify };
