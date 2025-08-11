package com.example.users.controller;

import java.util.HashMap;
import java.util.Map;

import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

import com.example.users.service.serviciousuarios;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import com.example.users.models.response;
@RestController
@RequestMapping("/users")
@CrossOrigin(origins = "*")
public class loggin {
	private serviciousuarios servicio;
	private loggin(serviciousuarios servicio) {
		this.servicio = servicio;
	}
	@GetMapping("/getserverkey")
	public String getserverkey() {
		//@RequestBody String cuerpo
		/*
		 1. Primero debemos recibir los datos que necesitamos
		 2. Despues hacemos el post al servidor:
		 
		 */
		String contenido = this.servicio.getServerPublicKey();
		String url = "http://localhost:8000/getserverkey";
		//System.out.println(respuesta);
		//System.out.print(contenido);
		String respuesta = this.servicio.requestPostTextText(url, contenido);
		return respuesta;
	}
	@PostMapping("/login")
	public boolean login(@RequestBody String cuerpo) throws Exception {
		//Llave de la api
		String apikey = this.servicio.getServerPublicKey();
		//System.out.print(cuerpo);
		String url = "http://127.0.0.1:8000/descifrarserver";
		Map<String, String> body = new HashMap<>();
		body.put("key", apikey);
		body.put("text", cuerpo);
		String contenido = this.servicio.requestPostJsonText(url, body);
		//Map<String, String> cosa = this.servicio.separacionByN(contenido);
		String url1 = "http://127.0.0.1:8001/loggin/";
		String response = this.servicio.requestPostTextText(url1, contenido);
		//System.out.println(response);
		//Una vez tenemos los datos, procedemos a pasar esto a django
		//System.out.println(contenido);
		if(response.equals("true")) {
			return true;
		}else {
			return false;
		}
		
	}
	@PostMapping("/loggearse")
	public String loggearse(@RequestBody String cuerpo) throws Exception {
		String llaveapi = this.servicio.getServerPublicKey();
		String url = "http://127.0.0.1:8000/descifrarserver";
		Map<String, String> body = new HashMap<>();
		body.put("key", llaveapi);
		body.put("text", cuerpo);
		String contenido = this.servicio.requestPostJsonText(url, body);
		String [] contenidolimpio = contenido.split("°");
		//Iv temporal : 3 | key temporal : 2
		//Obtener todos los salts:
		String carta = contenidolimpio[0] + "|" + contenidolimpio[1];
		//System.out.println(carta);
		String data = this.servicio.comprobarExist(carta);
		String ivlimpio = contenidolimpio[3].replace("\"", "");
		String datacipher = this.servicio.aesCipher(contenidolimpio[2], ivlimpio, data);
		//System.out.println(data);
		//System.out.println("Llave temporal: " + contenidolimpio[2]);
		//System.out.println("Iv temporal: "+ivlimpio);
		
		return datacipher;
	}
	@PostMapping("/signup")
	public Map<String, String>  signup(@RequestBody String cuerpo) throws Exception {
		String url = "http://127.0.0.1:8000/descifrarserver";
		//Ahora debemos descifrar lo que nos mandaron
		String llavep = this.servicio.getServerPublicKey();
		//HttpEntity<String> request = new HttpEntity<>()
		Map<String, String> body = new HashMap<>();
		body.put("key", llavep);
		body.put("text", cuerpo);
		String response = this.servicio.requestPostJsonText(url, body);
		//Una vez tenemos todo desencriptado, debemos proceder a separar las cosas y hashear lo que se deba hasehar
		String[] datos = response.split("°");
		String salt = this.servicio.genSalt(response);
		String usernametoHash = datos[0] + salt;
		String passwordtoHash = datos[1] + salt;
		//System.out.println(datos[0]);
		//System.out.println(datos[1]);
		String llavetemp = datos[4];
		String ivtemp = datos[3];
		//System.out.println(llavetemp + "\n" + ivtemp + "\n");
		String hashUsername = this.servicio.hash256(usernametoHash);
		String hashPassword = this.servicio.hash256(passwordtoHash);
		String realKey = this.servicio.hash256(salt + hashUsername + hashPassword + ivtemp);
		String RealIv = this.servicio.hash256(salt + usernametoHash + passwordtoHash + hashPassword + response + llavetemp);
		String cifrado = this.servicio.aesCipher(realKey, RealIv, datos[2]);
		String realKeyCipher = this.servicio.aesCipher(llavetemp, ivtemp, realKey);
		String RealIvCipher = this.servicio.aesCipher(llavetemp, ivtemp, RealIv);
		//Datos que se enviaran a la BD: hashusername, hashpassword, cifrado, realKey, RealIv
		//System.out.println(salt.length());
		//System.out.println(salt);
		String datosbd = hashUsername + "\n" + hashPassword + "\n" + cifrado + "\n" + realKey + "\n" + RealIv + "\n" + salt;
		String responsebd = this.servicio.requestPostTextText("http://127.0.0.1:8001/newusers/", datosbd);
		//System.out.println(realKey + "\n" + RealIv + "\n");
		response ress = this.servicio.convertJsonResponse(responsebd);
		if (!ress.getStatus()) {
			Map<String, String> cliente = new HashMap<>();
			cliente.put("key", "");
			cliente.put("iv", "");
			//System.out.println(ress.getMessage());
			//System.out.println(ress.getCode());
			//System.out.println(ress.getStatus());
			return cliente;
		}
		
		//Datos que se enviaran de vuelta al cliente: realKeyCipher, RealIvCipher
		Map<String, String> cliente = new HashMap<>();
		cliente.put("key", realKeyCipher);
		cliente.put("iv", RealIvCipher);
		
		return cliente;
	}

}
