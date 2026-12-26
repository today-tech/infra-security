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

package infra.security.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;

import java.util.Collection;

import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.core.GrantedAuthority;

/**
 * This is a Jackson mixin class helps in serialize/deserialize
 * {@link AnonymousAuthenticationToken} class.
 *
 * @author Sebastien Deleuze
 * @author Jitendra Singh
 * @see CoreJacksonModule
 * @see SecurityJacksonModules
 */
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, isGetterVisibility = JsonAutoDetect.Visibility.NONE,
        getterVisibility = JsonAutoDetect.Visibility.NONE, creatorVisibility = JsonAutoDetect.Visibility.ANY)
class AnonymousAuthenticationTokenMixin {

  /**
   * Constructor used by Jackson to create object of
   * {@link AnonymousAuthenticationToken}.
   *
   * @param keyHash hashCode of key provided at the time of token creation by using
   * {@link AnonymousAuthenticationToken#AnonymousAuthenticationToken(String, Object, Collection)}
   * @param principal the principal (typically a <code>UserDetails</code>)
   * @param authorities the authorities granted to the principal
   */
  @JsonCreator
  AnonymousAuthenticationTokenMixin(@JsonProperty("keyHash") Integer keyHash,
          @JsonProperty("principal") Object principal,
          @JsonProperty("authorities") Collection<? extends GrantedAuthority> authorities) {
  }

}
