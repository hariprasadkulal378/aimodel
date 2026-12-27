@echo off
cd /d "%~dp0.."
python scripts\generate_dataset.py --output datasets\synthetic_cyber_traffic.csv
python scripts\train_model.py
pause
