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
import infra.security.jackson.SecurityJacksonModule;
import infra.security.jackson.SecurityJacksonModules;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import infra.security.web.authentication.switchuser.SwitchUserGrantedAuthority;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.security.web.savedrequest.DefaultSavedRequest;
import infra.util.LinkedMultiValueMap;
import tools.jackson.core.Version;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

/**
 * Jackson module for infra-security-web. This module register
 * {@link DefaultCsrfTokenMixin}, {@link PreAuthenticatedAuthenticationTokenMixin} and
 * {@link SwitchUserGrantedAuthorityMixIn}.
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
 * @author Jitendra Singh
 * @see SecurityJacksonModules
 */
@SuppressWarnings("serial")
public class WebJacksonModule extends SecurityJacksonModule {

  public WebJacksonModule() {
    super(WebJacksonModule.class.getName(), new Version(1, 0, 0, null, null, null));
  }

  @Override
  public void configurePolymorphicTypeValidator(BasicPolymorphicTypeValidator.Builder builder) {
    builder.allowIfSubType(DefaultCsrfToken.class)
            .allowIfSubType(HttpCookie.class)
            .allowIfSubType(LinkedMultiValueMap.class)
            .allowIfSubType(DefaultSavedRequest.class)
            .allowIfSubType(WebAuthenticationDetails.class)
            .allowIfSubType(PreAuthenticatedAuthenticationToken.class)
            .allowIfSubType(SwitchUserGrantedAuthority.class);
  }

  @Override
  public void setupModule(SetupContext context) {
    context.setMixIn(DefaultCsrfToken.class, DefaultCsrfTokenMixin.class);
    context.setMixIn(PreAuthenticatedAuthenticationToken.class, PreAuthenticatedAuthenticationTokenMixin.class);
    context.setMixIn(SwitchUserGrantedAuthority.class, SwitchUserGrantedAuthorityMixIn.class);
  }

}
