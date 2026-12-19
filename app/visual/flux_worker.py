"""FLUX 系列（klein／schnell／FLUX 3 klein／Z-Image／Krea 2）生成工作程序（在 .venv-flux 的 Python 3.12 + mflux/MLX 下執行）。

主程式（Python 3.9）無法直接載入 mflux，所以用子程序常駐：
模型只載入一次，之後每行 stdin 一個 JSON 請求，stdout 回一行 JSON 結果。
請求：{"prompt": str, "seeds": [int], "width": int, "height": int, "steps": int, "out_prefix": str}
回覆：{"ok": true, "files": [str], "seconds": [float]} 或 {"ok": false, "error": str}
"""
import json
import os
import sys
import time


def main() -> None:
    import mlx.core as mx

    # MLX 預設會保留釋放掉的 GPU 記憶體當快取，16GB 的 Mac 會因此大量使用 swap、每張變慢 2–3 倍
    mx.set_cache_limit(int(os.environ.get("FLUX_CACHE_MB", "512")) * 1024 * 1024)
    model_path = os.environ["FLUX_MODEL_PATH"]
    variant = os.environ.get("FLUX_VARIANT", "klein")
    if variant == "klein":  # FLUX.2 klein 4B：參數只有 schnell 的 1/3，16GB 的 Mac 比較跑得動
        from mflux.models.common.config.model_config import AVAILABLE_MODELS
        from mflux.models.flux2.variants import Flux2Klein

        flux = Flux2Klein(model_config=AVAILABLE_MODELS["flux2-klein-4b"], quantize=None, model_path=model_path)
        extra = {"guidance": 1.0, "scheduler": "flow_match_euler_discrete"}
    elif variant == "flux3":  # FLUX 3 Image Klein（2026/10，5.6B＋Qwen3-VL-4B，蒸餾版 16 步）
        from mflux.models.flux3.variants.txt2img.flux3_klein import Flux3Klein

        flux = Flux3Klein(quantize=None, model_path=model_path)
        extra = {}
    elif variant == "zimage":  # Z-Image Turbo（通義 6B，9 步）
        from mflux.models.common.config import ModelConfig
        from mflux.models.z_image import ZImage

        flux = ZImage(model_config=ModelConfig.z_image_turbo(), quantize=None, model_path=model_path)
        extra = {}
    elif variant == "krea2":   # Krea 2 Turbo（12B，8 步）
        from mflux.models.krea2.variants.txt2img.krea2 import Krea2

        flux = Krea2(quantize=None, model_path=model_path)
        extra = {"guidance": 1.0}
    else:                   # FLUX.1-schnell 12B
        from mflux.models.common.config import ModelConfig
        from mflux.models.flux.variants.txt2img.flux import Flux1

        flux = Flux1(model_config=ModelConfig.from_name(model_name="schnell"), quantize=None, model_path=model_path)
        extra = {}
    if os.environ.get("FLUX_VAE_TILING", "1") == "1":
        # VAE 分塊解碼：解碼是峰值記憶體最高的一步，分塊可降低峰值（實測 14.4→12.8GB）
        from mflux.models.common.vae.tiling_config import TilingConfig

        flux.tiling_config = TilingConfig()
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        try:
            req = json.loads(line)
            files, secs = [], []
            for sd in req["seeds"]:
                t = time.time()
                img = flux.generate_image(seed=sd, prompt=req["prompt"], num_inference_steps=req.get("steps", 4),
                                          width=req.get("width", 768), height=req.get("height", 768), **extra)
                path = f"{req['out_prefix']}_{sd}.png"
                img.image.save(path)
                del img
                mx.clear_cache()
                files.append(path)
                secs.append(round(time.time() - t, 2))
            print(json.dumps({"ok": True, "files": files, "seconds": secs,
                              "peak_gb": round(mx.get_peak_memory() / 1e9, 2)}), flush=True)
            mx.reset_peak_memory()
        except Exception as e:  # noqa: BLE001
            print(json.dumps({"ok": False, "error": f"{type(e).__name__}: {str(e)[:300]}"}), flush=True)


if __name__ == "__main__":
    main()
