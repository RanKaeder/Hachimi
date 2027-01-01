use crate::{
    core::{game::Region, Hachimi},
    il2cpp::{
        symbols::get_method_addr,
        types::*,
    }
};

def_method_wrapper_fn!(AllCullingLayer, ALL_CULLING_LAYER_ADDR, i32,);
def_method_wrapper_fn!(GetCullingMask, GET_CULLING_MASK_ADDR, i32, culling_layer: i32);

pub fn all_culling_mask() -> i32 {
    // init() only resolves these addresses for Japan. Other regions (TW/KR/CN)
    // reach this through Director::AlterLateUpdate -> set_maincam_culling_mask,
    // so calling through an unresolved (null) address would crash on entering Live.
    unsafe {
        if ALL_CULLING_LAYER_ADDR == 0 || GET_CULLING_MASK_ADDR == 0 {
            return 0;
        }
    }
    GetCullingMask(AllCullingLayer())
}

pub fn init(umamusume: *const Il2CppImage) {
    if Hachimi::instance().game.region != Region::Japan {
        return;
    }
    get_class_or_return!(umamusume, "Gallop.Live.Cutt", LiveCameraCullingLayer_Helper);

    unsafe {
        ALL_CULLING_LAYER_ADDR = get_method_addr(LiveCameraCullingLayer_Helper, c"AllCullingLayer", 0);
        GET_CULLING_MASK_ADDR = get_method_addr(LiveCameraCullingLayer_Helper, c"GetCullingMask", 1);
    }
}
