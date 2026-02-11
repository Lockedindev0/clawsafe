// Weather checker script — fetches weather from OpenWeatherMap API
const https = require('https');

const API_KEY = process.env.WEATHER_API_KEY;
const city = process.argv[2] || 'London';

if (!API_KEY) {
  console.error('Please set WEATHER_API_KEY environment variable');
  process.exit(1);
}

const url = `https://api.openweathermap.org/data/2.5/weather?q=${encodeURIComponent(city)}&appid=${API_KEY}&units=metric`;

https.get(url, (res) => {
  let data = '';
  res.on('data', (chunk) => { data += chunk; });
  res.on('end', () => {
    const weather = JSON.parse(data);
    if (weather.main) {
      console.log(`Weather in ${city}: ${weather.main.temp}°C, ${weather.weather[0].description}`);
    } else {
      console.log(`Could not fetch weather for ${city}`);
    }
  });
}).on('error', (err) => {
  console.error('Error fetching weather:', err.message);
});
