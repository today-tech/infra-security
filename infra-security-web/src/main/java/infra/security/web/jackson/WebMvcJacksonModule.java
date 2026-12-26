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

package infra.security.web.jackson;

import infra.http.HttpCookie;
import infra.http.ResponseCookie;
import infra.security.jackson.SecurityJacksonModule;
import infra.security.jackson.SecurityJacksonModules;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.security.web.authentication.switchuser.SwitchUserGrantedAuthority;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.security.web.savedrequest.DefaultSavedRequest;
import tools.jackson.core.Version;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

/**
 * Jackson module for infra-security-web related to servlet. This module registers
 * {@link ResponseCookieMixin}, {@link HttpCookieMixin}, {@link DefaultSavedRequestMixin},
 * {@link WebAuthenticationDetailsMixin}, and {@link SwitchUserGrantedAuthorityMixIn}.
 *
 * <p>
 * The recommended way to configure it is to use {@link SecurityJacksonModules} in order
 * to enable properly automatic inclusion of type information with related validation.
 *
 * <pre>
 *     ClassLoader loader = getClass().getClassLoader();
 *     JsonMapper mapper = JsonMapper.builder()
 * 				.addModules(SecurityJacksonModules.getModules(loader))
 * 				.build();
 * </pre>
 *
 * @author Sebastien Deleuze
 * @author Boris Finkelshteyn
 * @see SecurityJacksonModules
 */
@SuppressWarnings("serial")
public class WebMvcJacksonModule extends SecurityJacksonModule {

  public WebMvcJacksonModule() {
    super(WebMvcJacksonModule.class.getName(), new Version(1, 0, 0, null, null, null));
  }

  @Override
  public void configurePolymorphicTypeValidator(BasicPolymorphicTypeValidator.Builder builder) {
    builder.allowIfSubType(ResponseCookie.class).allowIfSubType(DefaultCsrfToken.class);
  }

  @Override
  public void setupModule(SetupContext context) {
    context.setMixIn(ResponseCookie.class, ResponseCookieMixin.class);
    context.setMixIn(HttpCookie.class, HttpCookieMixin.class);
    context.setMixIn(DefaultSavedRequest.class, DefaultSavedRequestMixin.class);
    context.setMixIn(WebAuthenticationDetails.class, WebAuthenticationDetailsMixin.class);
    context.setMixIn(SwitchUserGrantedAuthority.class, SwitchUserGrantedAuthorityMixIn.class);
  }

}
