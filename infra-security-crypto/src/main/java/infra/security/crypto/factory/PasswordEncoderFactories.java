/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.crypto.factory;

import java.util.HashMap;
import java.util.Map;

import infra.security.crypto.argon2.Argon2PasswordEncoder;
import infra.security.crypto.bcrypt.BCryptPasswordEncoder;
import infra.security.crypto.password.DelegatingPasswordEncoder;
import infra.security.crypto.password.LdapShaPasswordEncoder;
import infra.security.crypto.password.Md4PasswordEncoder;
import infra.security.crypto.password.MessageDigestPasswordEncoder;
import infra.security.crypto.password.NoOpPasswordEncoder;
import infra.security.crypto.password.PasswordEncoder;
import infra.security.crypto.password.Pbkdf2PasswordEncoder;
import infra.security.crypto.password.StandardPasswordEncoder;
import infra.security.crypto.scrypt.SCryptPasswordEncoder;

/**
 * Used for creating {@link PasswordEncoder} instances
 *
 * @author Rob Winch
 */
public final class PasswordEncoderFactories {

  private PasswordEncoderFactories() {
  }

  /**
   * Creates a {@link DelegatingPasswordEncoder} with default mappings. Additional
   * mappings may be added and the encoding will be updated to conform with best
   * practices. However, due to the nature of {@link DelegatingPasswordEncoder} the
   * updates should not impact users. The mappings current are:
   *
   * <ul>
   * <li>bcrypt - {@link BCryptPasswordEncoder} (Also used for encoding)</li>
   * <li>ldap -
   * {@link LdapShaPasswordEncoder}</li>
   * <li>MD4 -
   * {@link Md4PasswordEncoder}</li>
   * <li>MD5 - {@code new MessageDigestPasswordEncoder("MD5")}</li>
   * <li>noop -
   * {@link NoOpPasswordEncoder}</li>
   * <li>pbkdf2 - {@link Pbkdf2PasswordEncoder#defaultsForInfraSecurity_v5_5()}</li>
   * <li>pbkdf2@InfraSecurity -
   * {@link Pbkdf2PasswordEncoder#defaultsForInfraSecurity_v5_8()}</li>
   * <li>scrypt - {@link SCryptPasswordEncoder#defaultsForInfraSecurity_v4_1()}</li>
   * <li>scrypt@InfraSecurity -
   * {@link SCryptPasswordEncoder#defaultsForInfraSecurity_v5_8()}</li>
   * <li>SHA-1 - {@code new MessageDigestPasswordEncoder("SHA-1")}</li>
   * <li>SHA-256 - {@code new MessageDigestPasswordEncoder("SHA-256")}</li>
   * <li>sha256 -
   * {@link StandardPasswordEncoder}</li>
   * <li>argon2 - {@link Argon2PasswordEncoder#defaultsForInfraSecurity_v5_2()}</li>
   * <li>argon2@InfraSecurity -
   * {@link Argon2PasswordEncoder#defaultsForInfraSecurity_v5_8()}</li>
   * </ul>
   *
   * @return the {@link PasswordEncoder} to use
   */
  @SuppressWarnings("deprecation")
  public static PasswordEncoder createDelegatingPasswordEncoder() {
    String encodingId = "bcrypt";
    Map<String, PasswordEncoder> encoders = new HashMap<>();
    encoders.put(encodingId, new BCryptPasswordEncoder());
    encoders.put("ldap", new LdapShaPasswordEncoder());
    encoders.put("MD4", new Md4PasswordEncoder());
    encoders.put("MD5", new MessageDigestPasswordEncoder("MD5"));
    encoders.put("noop", NoOpPasswordEncoder.getInstance());
    encoders.put("pbkdf2", Pbkdf2PasswordEncoder.defaultsForInfraSecurity_v5_5());
    encoders.put("pbkdf2@InfraSecurity", Pbkdf2PasswordEncoder.defaultsForInfraSecurity_v5_8());
    encoders.put("scrypt", SCryptPasswordEncoder.defaultsForInfraSecurity_v4_1());
    encoders.put("scrypt@InfraSecurity", SCryptPasswordEncoder.defaultsForInfraSecurity_v5_8());
    encoders.put("SHA-1", new MessageDigestPasswordEncoder("SHA-1"));
    encoders.put("SHA-256",
            new MessageDigestPasswordEncoder("SHA-256"));
    encoders.put("sha256", new StandardPasswordEncoder());
    encoders.put("argon2", Argon2PasswordEncoder.defaultsForInfraSecurity_v5_2());
    encoders.put("argon2@InfraSecurity", Argon2PasswordEncoder.defaultsForInfraSecurity_v5_8());
    return new DelegatingPasswordEncoder(encodingId, encoders);
  }

}
