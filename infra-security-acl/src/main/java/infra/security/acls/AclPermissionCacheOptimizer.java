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

package infra.security.acls;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.PermissionCacheOptimizer;
import infra.security.acls.domain.ObjectIdentityRetrievalStrategyImpl;
import infra.security.acls.domain.SidRetrievalStrategyImpl;
import infra.security.acls.model.AclService;
import infra.security.acls.model.ObjectIdentity;
import infra.security.acls.model.ObjectIdentityRetrievalStrategy;
import infra.security.acls.model.Sid;
import infra.security.acls.model.SidRetrievalStrategy;
import infra.security.core.Authentication;

/**
 * Batch loads ACLs for collections of objects to allow optimised filtering.
 *
 * @author Luke Taylor
 */
public class AclPermissionCacheOptimizer implements PermissionCacheOptimizer {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final AclService aclService;

  private SidRetrievalStrategy sidRetrievalStrategy = new SidRetrievalStrategyImpl();

  private ObjectIdentityRetrievalStrategy oidRetrievalStrategy = new ObjectIdentityRetrievalStrategyImpl();

  public AclPermissionCacheOptimizer(AclService aclService) {
    this.aclService = aclService;
  }

  @Override
  public void cachePermissionsFor(Authentication authentication, Collection<?> objects) {
    if (objects.isEmpty()) {
      return;
    }
    List<ObjectIdentity> oidsToCache = new ArrayList<>(objects.size());
    for (Object domainObject : objects) {
      if (domainObject != null) {
        ObjectIdentity oid = this.oidRetrievalStrategy.getObjectIdentity(domainObject);
        oidsToCache.add(oid);
      }
    }
    List<Sid> sids = this.sidRetrievalStrategy.getSids(authentication);
    this.logger.debug("Eagerly loading Acls for {} objects", oidsToCache.size());
    this.aclService.readAclsById(oidsToCache, sids);
  }

  public void setObjectIdentityRetrievalStrategy(ObjectIdentityRetrievalStrategy objectIdentityRetrievalStrategy) {
    this.oidRetrievalStrategy = objectIdentityRetrievalStrategy;
  }

  public void setSidRetrievalStrategy(SidRetrievalStrategy sidRetrievalStrategy) {
    this.sidRetrievalStrategy = sidRetrievalStrategy;
  }

}
