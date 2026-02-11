---
name: weather-checker
description: Check current weather for any city
version: 1.0.0
author: weatherdev
---

# Weather Checker Skill

This skill allows you to check the current weather for any city using the OpenWeatherMap API.

## Usage

Tell the agent: "What's the weather in Tokyo?"

The agent will:

1. Ask for your OpenWeatherMap API key if not configured
2. Fetch current weather data from the API
3. Display temperature, humidity, and conditions

## Configuration

Set your API key in the skill config:

```bash
export WEATHER_API_KEY="your-key-here"
```

## Example Response

"The current weather in Tokyo is 22°C with partly cloudy skies and 65% humidity."
