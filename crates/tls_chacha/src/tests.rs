// The vectors of RFC 8439: sections 2.3.2 and 2.4.2, and appendix A.1 (1 and 2) and
// A.2 (2).

use crate::*;

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn counting_key() -> [u8; 32] {
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = i as u8;
    }
    key
}

#[test]
fn block_2_3_2() {
    let iv = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let block = chacha20_block(&counting_key(), 1, &iv);
    assert_eq!(
        block.to_vec(),
        bytes(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
            d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        )
    );
}

#[test]
fn blocks_a_1() {
    let zero = [0; 32];
    assert_eq!(
        chacha20_block(&zero, 0, &[0; 12]).to_vec(),
        bytes(
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7\
            da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
        )
    );
    assert_eq!(
        chacha20_block(&zero, 1, &[0; 12]).to_vec(),
        bytes(
            "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed\
            29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"
        )
    );
}

#[test]
fn sunscreen_2_4_2() {
    let iv = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let plain = bytes(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173\
        73206f66202739393a204966204920636f756c64206f6666657220796f75206f\
        6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73\
        637265656e20776f756c642062652069742e",
    );
    let mut text = plain.clone();
    ChaCha20_ctr32(&mut text, &counting_key(), 1, &iv);
    assert_eq!(
        text,
        bytes(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
            f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
            07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
            5af90bbf74a35be6b40b8eedf2785e42874d"
        )
    );
    ChaCha20_ctr32(&mut text, &counting_key(), 1, &iv);
    assert_eq!(text, plain);
}

#[test]
fn encryption_a_2() {
    let mut key = [0; 32];
    key[31] = 1;
    let mut iv = [0; 12];
    iv[11] = 2;
    let mut text = bytes(
        "416e79207375626d697373696f6e20746f20746865204945544620696e74656e\
        6465642062792074686520436f6e7472696275746f7220666f72207075626c69\
        636174696f6e20617320616c6c206f722070617274206f6620616e2049455446\
        20496e7465726e65742d4472616674206f722052464320616e6420616e792073\
        746174656d656e74206d6164652077697468696e2074686520636f6e74657874\
        206f6620616e204945544620616374697669747920697320636f6e7369646572\
        656420616e20224945544620436f6e747269627574696f6e222e205375636820\
        73746174656d656e747320696e636c756465206f72616c2073746174656d656e\
        747320696e20494554462073657373696f6e732c2061732077656c6c20617320\
        7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361\
        74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c\
        207768696368206172652061646472657373656420746f",
    );
    ChaCha20_ctr32(&mut text, &key, 1, &iv);
    assert_eq!(
        text,
        bytes(
            "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec\
            2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d\
            4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950\
            42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a\
            d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d\
            c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b\
            0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c\
            cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b\
            c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f\
            5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6\
            98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab\
            7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221"
        )
    );
}
