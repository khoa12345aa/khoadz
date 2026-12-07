P=".venv/Scripts/python.exe src/v2_lanl_model.py dev"
$P --tag "tắt hết (= v1)" --cfg '{}'
$P --tag "chỉ điểm mềm 0.9^2" --cfg '{"floor": 0.9, "power": 2}'
$P --tag "spray" --cfg '{"spray": true}'
$P --tag "kerb" --cfg '{"kerb": true}'
$P --tag "selfdev" --cfg '{"selfdev": true}'
$P --tag "jump max" --cfg '{"jump": "max"}'
$P --tag "kerb+selfdev+spray, mềm" --cfg '{"kerb": true, "selfdev": true, "spray": true, "floor": 0.9, "power": 2}'
