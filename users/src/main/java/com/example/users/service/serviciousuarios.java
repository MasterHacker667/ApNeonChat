package com.example.users.service;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ResourceLoader;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

import com.example.users.models.response;
import com.fasterxml.jackson.databind.ObjectMapper;

@Service
public class serviciousuarios {
	
	@Autowired
	private ResourceLoader resourceloader;
	public String getServerPublicKey() {
		/*
		 Pedimos la llave que esta dentro de este misom proyecto
		 
		 * */
		Resource resource = resourceloader.getResource("classpath:publickey.pem");
		try {
			InputStream inputsetram = resource.getInputStream();
			BufferedReader reader = new BufferedReader(new InputStreamReader(inputsetram, StandardCharsets.UTF_8));
			String content = reader.lines().collect(Collectors.joining("\n"));
		    //System.out.println(content); // imprime el contenido del .pem
		    return content;
		}catch (Exception e) {
			return "{'message' : 'Error no key detected or corrupted proccess', 'code' : 401, 'status' : False}";
		}
	}
	public String requestPostTextText(String url, String contenido) {
		RestTemplate restTemplate = new RestTemplate();
		HttpHeaders headers = new HttpHeaders();
		headers.setContentType(MediaType.TEXT_PLAIN);
		HttpEntity<String> request = new HttpEntity<>(contenido, headers);
		String respuesta = restTemplate.postForObject(url, request, String.class);
		return respuesta.replace("\\n", "\n");
	}
	public String requestPostJsonText(String url, Map<String, String> body) {
		RestTemplate restTemplate = new RestTemplate();
		HttpHeaders headers = new HttpHeaders();
		headers.setContentType(MediaType.APPLICATION_JSON);
		HttpEntity<Map<String, String>> request = new HttpEntity<>(body, headers);
		ResponseEntity<String> response = restTemplate.postForEntity(url, request, String.class);
		return response.getBody();
		
	}
	public String hash256(String algo) {
		try {
			 MessageDigest digest = MessageDigest.getInstance("SHA-256");
			 byte[] hashBytes = digest.digest(algo.getBytes("UTF-8"));
			 StringBuilder hexString = new StringBuilder();
			 for (byte b : hashBytes) {
				 String hex = Integer.toHexString(0xff & b);
	             if (hex.length() == 1) hexString.append('0');
	             hexString.append(hex);
			 }

			 return hexString.toString();
		}catch (Exception e){
			return "{'message' : 'Error trying to hash something', 'status' : false, 'code' : 201}";
		}
	}
	public Map<String, String>separacionByN(String text){
		String data1 = text.replace("\\n", "\n");
		String[] data = data1.split("\n");
		Map<String, String>  cosas = new HashMap<>();
		int ih = 0;
		for(String parte : data) {
			String cosa = parte.replace("\"", "");
			//System.out.println(cosa);
			if(ih == 0) {
				cosas.put("username", cosa);
			}else if(ih == 1) {
				cosas.put("password", cosa);
			}else if(ih == 2) {
				cosas.put("email", cosa);
			}else if (ih == 3) {
				cosas.put("IV", cosa);
			}else if(ih == 4) {
				cosas.put("key", cosa);
			}
			ih +=1;
		}
		
		return cosas;
	}
	public String genSalt(String algo) {
		SecureRandom random = new SecureRandom();
		int numero = random.nextInt(10000);
		String dar = numero + algo + algo + numero+algo;
		return this.hash256(dar);
	}
	public String comprobarExist(String carta) {
		RestTemplate restTemplate = new RestTemplate();
		String url = "http://127.0.0.1:8001/saltss/";
		String respuesta = restTemplate.postForObject(url, carta,String.class);
		//System.out.println(respuesta);
		return respuesta;
		
	}
	public String aesCipher(String key, String iv, String texto)throws Exception {
		byte[] keyBytes = key.getBytes("UTF-8");
		byte[] ivBytes = iv.getBytes("UTF-8");
		keyBytes = java.util.Arrays.copyOf(keyBytes, 32);
	    ivBytes = java.util.Arrays.copyOf(ivBytes, 16);
	    
	    SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");
	    IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);
	    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
	    cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);
	    
	    byte[] encrypted = cipher.doFinal(texto.getBytes("UTF-8"));
	    return Base64.getEncoder().encodeToString(encrypted);
	}
	public String aesDescipher(String key, String iv, String texto) throws Exception {
		byte[] keyBytes = key.getBytes("UTF-8");
	    byte[] ivBytes = iv.getBytes("UTF-8");
	    keyBytes = java.util.Arrays.copyOf(keyBytes, 32); // AES-256
	    ivBytes = java.util.Arrays.copyOf(ivBytes, 16);   // IV de 16 bytes

	    // Configuramos AES CBC con PKCS5Padding
	    SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");
	    IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);
	    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");

	    // Inicializamos para descifrar
	    cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);

	    // Decodificamos el texto Base64 y luego desciframos
	    byte[] decoded = Base64.getDecoder().decode(texto);
	    byte[] original = cipher.doFinal(decoded);

	    return new String(original, "UTF-8");
	}
	public response convertJsonResponse(String json) throws Exception {
		ObjectMapper mapper = new ObjectMapper();
		return mapper.readValue(json, response.class);
	}

}
